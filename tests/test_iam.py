"""Security regression tests with real HTTP request parsing and mocked IdP responses."""
import time
from urllib.parse import parse_qs

import httpx
import pytest
from fastapi.testclient import TestClient

from identitybridge.api import create_app
from identitybridge.auth import IdentitySettings, Introspector, InvalidToken, IdentityUnavailable
from identitybridge.store import Store, USERS, PATCH, LIST

ISSUER='https://identity.example.invalid/realms/identitybridge'
URL=ISSUER+'/protocol/openid-connect/token/introspect'
SECRET='test-only-placeholder-secret-not-a-credential'


def claims(subject='employee-id',client='identitybridge-web',scope='',**extra):
    return {'active':True,'iss':ISSUER,'aud':['identitybridge-api'],'sub':subject,
            'client_id':client,'azp':client,'scope':scope,'token_type':'Bearer',
            'typ':'Bearer','exp':time.time()+300,**extra}


@pytest.fixture
def lab(tmp_path):
    tokens={'employee':claims(),'external':claims('client-id'), 'auditor':claims('audit-id'),
            'unknown':claims('unprovisioned'),
            'provisioner':claims('provisioner-id','identity-provisioner','identity.provision'),
            'worker':claims('worker-id','report-worker','workload.read'),
            'wrong-scope':claims('worker-id','report-worker','identity.provision'),
            'wrong-client':claims('other','report-worker','identity.provision'),
            'human-with-scope':claims('employee-id','identitybridge-web','identity.provision')}
    def mock(request):
        assert str(request.url)==URL
        assert request.method=='POST' and request.headers['authorization'].startswith('Basic ')
        data=parse_qs(request.content.decode())
        assert data['token_type_hint']==['access_token']
        token=data['token'][0]
        if token=='outage':
            raise httpx.ReadTimeout('fixture outage',request=request)
        if token=='bad-json':
            return httpx.Response(200,content=b'not json')
        if token=='redirect':
            return httpx.Response(302,headers={'location':'http://attacker.invalid'})
        return httpx.Response(200,json=tokens.get(token,{'active':False}))
    store=Store(tmp_path/'directory.sqlite')
    introspector=Introspector(IdentitySettings(ISSUER,URL,SECRET),httpx.MockTransport(mock))
    client=TestClient(create_app(store,introspector))
    return client,store,tokens,introspector


def header(token):
    return {'Authorization':'Bearer '+token}


def new_user(client,subject='employee-id',username='employee',active=True):
    return client.post('/scim/v2/Users',headers=header('provisioner'),json={
        'schemas':[USERS],'externalId':subject,'userName':username,'active':active})


def group(client,group_id,user_id):
    return client.patch('/scim/v2/Groups/'+group_id,headers=header('provisioner'),json={
        'schemas':[PATCH],'Operations':[{'op':'add','path':'members','value':[{'value':user_id}]}]})


def active(client,user_id,value):
    return client.patch('/scim/v2/Users/'+user_id,headers=header('provisioner'),json={
        'schemas':[PATCH],'Operations':[{'op':'replace','path':'active','value':value}]})


def test_identity_lifecycle(lab):
    client,store,_,_=lab
    assert client.get('/v1/employee',headers=header('employee')).status_code==403
    result=new_user(client); assert result.status_code==201
    uid=result.json()['id']; assert result.headers['location'].endswith(uid)
    assert client.get('/v1/employee',headers=header('employee')).status_code==403
    assert group(client,'employees',uid).status_code==200
    assert client.get('/v1/employee',headers=header('employee')).status_code==200
    assert client.get('/v1/client',headers=header('employee')).status_code==403
    assert active(client,uid,False).status_code==200
    # The SAME still-active upstream token must no longer give local access.
    assert client.get('/v1/employee',headers=header('employee')).status_code==403
    assert active(client,uid,True).status_code==200
    assert client.get('/v1/employee',headers=header('employee')).status_code==200
    removed=client.patch('/scim/v2/Groups/employees',headers=header('provisioner'),json={
        'schemas':[PATCH],'Operations':[{'op':'remove','path':f'members[value eq "{uid}"]'}]})
    assert removed.status_code==200
    assert client.get('/v1/employee',headers=header('employee')).status_code==403
    assert any(e['reason']=='inactive_or_unprovisioned' for e in store.recent_audit())


@pytest.mark.parametrize('path,token,expected',[
    ('/v1/workload','worker',200),('/v1/workload','wrong-scope',403),
    ('/v1/workload','provisioner',403),('/v1/workload','employee',403),
    ('/v1/employee','worker',403),('/scim/v2/Users','provisioner',200),
    ('/scim/v2/Users','worker',403),('/scim/v2/Users','wrong-client',403),
    ('/scim/v2/Users','human-with-scope',403),('/v1/audit','worker',403),
    ('/v1/audit','auditor',403),('/v1/employee','unknown',403),
    ('/v1/employee','outage',503),('/v1/employee','redirect',503),
    ('/v1/employee','bad-json',503),('/v1/employee','not-a-token',401)])
def test_access_matrix(lab,path,token,expected):
    client,*_=lab
    assert client.get(path,headers=header(token)).status_code==expected


@pytest.mark.parametrize('change',[
    {'active':False},{'active':'true'},{'iss':'https://wrong.invalid'},
    {'aud':'other-api'},{'aud':None},{'exp':0},{'exp':'9999999999'},
    {'nbf':9999999999},{'nbf':'1'},{'sub':None},{'sub':''},
    {'token_type':'Refresh'},{'typ':'ID'},{'client_id':'untrusted'},
    {'client_id':['identitybridge-web'],'azp':['identitybridge-web']},
    {'exp':10**1000},
    {'azp':'other-client'},{'scope':['workload.read']}, {'aud':{'x':'identitybridge-api'}}])
def test_introspection_rejects_invalid_claims(lab,change):
    _,_,tokens,verifier=lab
    tokens['invalid']=claims(**change)
    with pytest.raises(InvalidToken):
        verifier.verify('invalid')


@pytest.mark.parametrize('authorization',[None,'Basic abc','Bearer','Bearer x y','Bearer '+('x'*8193)])
def test_invalid_authorization(lab,authorization):
    client,*_=lab
    headers={'Authorization':authorization} if authorization is not None else {}
    result=client.get('/v1/workload',headers=headers)
    assert result.status_code==401
    assert result.headers['WWW-Authenticate']=='Bearer'


def test_duplicate_provisioning_and_group_idempotency(lab):
    client,store,*_=lab
    uid=new_user(client).json()['id']
    assert new_user(client).status_code==409
    assert new_user(client,'other','EMPLOYEE').status_code==409
    assert group(client,'employees',uid).status_code==200
    assert len(group(client,'employees',uid).json()['members'])==1
    assert group(client,'employees','unknown-id').status_code==400
    assert group(client,'unknown-group',uid).status_code==404
    assert len(store.users())==1


def test_scim_permissions_and_audit(lab):
    client,store,*_=lab
    uid=new_user(client,'audit-id','auditor').json()['id']
    assert group(client,'auditors',uid).status_code==200
    assert client.get('/v1/audit',headers=header('auditor')).status_code==200
    assert client.get('/scim/v2/Users',headers=header('auditor')).status_code==403
    listing=client.get('/scim/v2/Users',headers=header('provisioner'))
    assert listing.json()['schemas']==[LIST]
    assert listing.headers['content-type'].startswith('application/scim+json')
    assert client.get('/scim/v2/Users?filter=x',headers=header('provisioner')).status_code==400
    assert client.patch('/scim/v2/Users/'+uid,headers=header('provisioner'),json={
        'schemas':[PATCH],'Operations':[{'op':'replace','path':'externalId','value':'employee-id'}]}).status_code==400
    assert active(client,uid,'false').status_code==400
    assert new_user(client,'other','other','false').status_code==400
    content=str(store.recent_audit())
    assert SECRET not in content and 'Bearer ' not in content


def test_separate_client_and_employee_access(lab):
    client,*_=lab
    uid=new_user(client,'client-id','client').json()['id']
    assert group(client,'clients',uid).status_code==200
    assert client.get('/v1/client',headers=header('external')).status_code==200
    assert client.get('/v1/employee',headers=header('external')).status_code==403


def test_body_limit_and_health(lab):
    client,*_=lab
    assert client.post('/scim/v2/Users',headers=header('provisioner'),content=b'x'*17000).status_code==413
    assert client.get('/health/ready').status_code==200
    assert client.get('/health/live').headers['cache-control']=='no-store'


def test_group_update_rolls_back_if_any_member_unknown(lab):
    client,store,*_=lab
    uid=new_user(client).json()['id']
    result=client.patch('/scim/v2/Groups/employees',headers=header('provisioner'),json={
        'schemas':[PATCH],'Operations':[{'op':'add','path':'members','value':[{'value':uid},{'value':'unknown'}]}]})
    assert result.status_code==400
    assert next(g for g in store.groups() if g['id']=='employees')['members']==[]


def test_bad_json_is_sanitized(lab):
    client,*_=lab
    response=client.post('/scim/v2/Users',headers={**header('provisioner'),'content-type':'application/json'},
                         content=b'{"mock-sensitive-marker":')
    assert response.status_code==400
    assert 'mock-sensitive-marker' not in response.text
    assert response.headers['content-type'].startswith('application/scim+json')
    assert response.headers['cache-control']=='no-store'


@pytest.mark.parametrize('url',['http://public.example.invalid','ftp://localhost','https://a:b@example.invalid','https://example.invalid?x=y'])
def test_insecure_identity_configuration_rejected(url):
    with pytest.raises(ValueError):
        IdentitySettings(url,URL,SECRET,local_demo=False)
