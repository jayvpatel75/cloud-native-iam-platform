"""Demonstrate actual API decisions with a synthetic HTTP introspection fixture.

No listening network server, real bearer token, real directory or paid service.
The temporary directory is discarded; audit events are summarized, not published.
"""
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import time
from urllib.parse import parse_qs

import httpx
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from identitybridge.api import create_app
from identitybridge.auth import IdentitySettings, Introspector
from identitybridge.store import Store, USERS, PATCH

ISSUER = 'https://fixture.example.invalid/realms/lab'


def main():
    identities = {'employee':('alice','identitybridge-web',''),
                  'external':('bob','identitybridge-web',''),
                  'worker':('worker','report-worker','workload.read'),
                  'provisioner':('provisioner','identity-provisioner','identity.provision')}

    def idp(request):
        token = parse_qs(request.content.decode()).get('token',[''])[0]
        if token == 'unavailable':
            raise httpx.ReadTimeout('simulated outage',request=request)
        if token not in identities:
            return httpx.Response(200,json={'active':False})
        sub,client,scope=identities[token]
        return httpx.Response(200,json={'active':True,'iss':ISSUER,'aud':'identitybridge-api',
            'sub':sub,'client_id':client,'azp':client,'token_type':'Bearer','typ':'Bearer',
            'scope':scope,'exp':time.time()+120})

    with TemporaryDirectory() as directory:
        store=Store(Path(directory)/'fixture.sqlite')
        verifier=Introspector(IdentitySettings(ISSUER,ISSUER+'/introspect',
            'synthetic-only-placeholder-secret'),httpx.MockTransport(idp))
        client=TestClient(create_app(store,verifier))
        outcomes=[]
        def step(label,method,path,token,expected,body=None):
            response=client.request(method,path,headers={'Authorization':'Bearer '+token},json=body)
            outcomes.append({'case':label,'expected':expected,'observed':response.status_code,
                             'pass':response.status_code==expected})
            if response.status_code!=expected:
                raise RuntimeError(f'Unexpected response in {label}: {response.status_code}')
            return response.json()

        step('Unprovisioned employee denied','GET','/v1/employee','employee',403)
        user=step('Provision employee','POST','/scim/v2/Users','provisioner',201,
                  {'schemas':[USERS],'externalId':'alice','userName':'employee'})
        uid=user['id']
        step('Provisioned without group denied','GET','/v1/employee','employee',403)
        step('Assign employee group','PATCH','/scim/v2/Groups/employees','provisioner',200,
             {'schemas':[PATCH],'Operations':[{'op':'add','path':'members','value':[{'value':uid}]}]})
        step('Employee allowed','GET','/v1/employee','employee',200)
        step('External user denied','GET','/v1/employee','external',403)
        step('Report worker allowed','GET','/v1/workload','worker',200)
        step('Report worker cannot provision','GET','/scim/v2/Users','worker',403)
        step('Offboard employee','PATCH','/scim/v2/Users/'+uid,'provisioner',200,
             {'schemas':[PATCH],'Operations':[{'op':'replace','path':'active','value':False}]})
        step('Same token rejected after deactivation','GET','/v1/employee','employee',403)
        step('Invalid token rejected','GET','/v1/employee','invalid',401)
        step('Identity provider failure denied','GET','/v1/employee','unavailable',503)
        logs=store.recent_audit()
        result={'mode':'synthetic introspection fixture; real API and SQLite directory',
                'cases':outcomes,'passed':sum(x['pass'] for x in outcomes),
                'total':len(outcomes),'audit_events':len(logs)}
        print(json.dumps(result,indent=2))


if __name__=='__main__':
    main()
