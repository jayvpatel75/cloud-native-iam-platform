"""Generate private, random local-only Keycloak credentials and a realm import."""
import json
from pathlib import Path
from secrets import token_urlsafe

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / '.demo'


def main():
    DEMO.mkdir(exist_ok=True)
    if (DEMO / 'credentials.json').exists() or (DEMO / 'identitybridge-realm.json').exists() or (ROOT / '.env').exists():
        raise SystemExit('Demo configuration already exists; use the existing files. Do not overwrite running credentials.')
    keys = {name: token_urlsafe(32) for name in ('ADMIN_PASSWORD','OIDC_CLIENT_SECRET',
        'WORKER_SECRET','PROVISIONER_SECRET','EMPLOYEE_PASSWORD','CLIENT_PASSWORD','AUDITOR_PASSWORD')}
    audience = {'name':'identitybridge-audience','protocol':'openid-connect','protocolMapper':'oidc-audience-mapper',
                'config':{'included.client.audience':'identitybridge-api','id.token.claim':'false',
                          'access.token.claim':'true','introspection.token.claim':'true'}}
    def client(client_id, secret=None, **kwargs):
        data = {'clientId':client_id,'protocol':'openid-connect','enabled':True,
                'publicClient':secret is None,'standardFlowEnabled':False,'directAccessGrantsEnabled':False,
                'implicitFlowEnabled':False,'serviceAccountsEnabled':False,'fullScopeAllowed':False,
                'defaultClientScopes':['profile','identitybridge-audience'],'optionalClientScopes':[]}
        if secret:
            data['secret'] = secret
        return {**data,**kwargs}
    realm = {'realm':'identitybridge','enabled':True,'sslRequired':'none','registrationAllowed':False,
        'accessTokenLifespan':120,'ssoSessionIdleTimeout':600,'bruteForceProtected':True,
        'clientScopes':[
            {'name':'identitybridge-audience','protocol':'openid-connect','protocolMappers':[audience],
             'attributes':{'include.in.token.scope':'false'}},
            {'name':'workload.read','protocol':'openid-connect','attributes':{'include.in.token.scope':'true'}},
            {'name':'identity.provision','protocol':'openid-connect','attributes':{'include.in.token.scope':'true'}}],
        'clients':[
            client('identitybridge-api',keys['OIDC_CLIENT_SECRET'],bearerOnly=False),
            client('identitybridge-web',standardFlowEnabled=True,
                   # This realm imports custom scopes. Explicitly map the stable
                   # user subject for access tokens and API introspection.
                   protocolMappers=[{'name':'subject','protocol':'openid-connect',
                       'protocolMapper':'oidc-sub-mapper',
                       'config':{'access.token.claim':'true','introspection.token.claim':'true'}}],
                   redirectUris=['http://127.0.0.1:8766/callback'],
                   webOrigins=['http://127.0.0.1:8766'],attributes={'pkce.code.challenge.method':'S256'}),
            client('report-worker',keys['WORKER_SECRET'],serviceAccountsEnabled=True,
                   defaultClientScopes=['identitybridge-audience','workload.read']),
            client('identity-provisioner',keys['PROVISIONER_SECRET'],serviceAccountsEnabled=True,
                   defaultClientScopes=['identitybridge-audience','identity.provision'])],
        'users':[{'username':u,'enabled':True,'emailVerified':True,
                  'firstName':'Demo','lastName':u,'email':u+'@example.invalid',
                  'credentials':[{'type':'password','value':keys[k],'temporary':False}]}
                 for u,k in [('employee','EMPLOYEE_PASSWORD'),('external-client','CLIENT_PASSWORD'),('auditor','AUDITOR_PASSWORD')]]}
    (DEMO / 'identitybridge-realm.json').write_text(json.dumps(realm,indent=2),encoding='utf-8')
    (DEMO / 'credentials.json').write_text(json.dumps(keys,indent=2),encoding='utf-8')
    (ROOT / '.env').write_text('\n'.join(f'{k}={v}' for k,v in keys.items())+'\n',encoding='utf-8')
    print('Generated local-only random credentials. .env and .demo/ are gitignored. Never publish them.')


if __name__ == '__main__':
    main()
