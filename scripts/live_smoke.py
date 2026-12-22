"""Live integration against ONLY the loopback, generated Keycloak demo realm.

Exercises authorization code + S256 PKCE (test login form, no password grant),
client credentials, and SCIM deactivation. No tokens/passwords are printed.
"""
import base64
import hashlib
import json
from pathlib import Path
import re
from secrets import token_urlsafe
import time
from urllib.parse import urlparse, parse_qs, urlencode, urljoin
import sys

import httpx
from playwright.sync_api import sync_playwright, TimeoutError as BrowserTimeout

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from identitybridge.auth import Introspector, IdentitySettings
from identitybridge.store import USERS, PATCH

ISSUER = 'http://localhost:8080/realms/identitybridge'
ENDPOINT = ISSUER+'/protocol/openid-connect'
API = 'http://127.0.0.1:8000'
REDIRECT = 'http://127.0.0.1:8766/callback'


class DemoFailure(RuntimeError):
    """Only internally authored, non-secret diagnostic messages."""


def service_token(http, client, secret):
    r=http.post(ENDPOINT+'/token',auth=(client,secret),data={'grant_type':'client_credentials'})
    r.raise_for_status()
    print(f'PASS OAuth client credentials for {client}',flush=True)
    return r.json()['access_token']


def human_token(http, username, password):
    verifier=token_urlsafe(48)
    challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
    state=token_urlsafe(32)
    auth_url=ENDPOINT+'/auth?'+urlencode({'client_id':'identitybridge-web','response_type':'code',
        'scope':'openid','redirect_uri':REDIRECT,'state':state,'response_mode':'query',
        'code_challenge':challenge,'code_challenge_method':'S256','prompt':'login'})
    # Use a real, isolated browser context for localhost secure-cookie behavior.
    # No rewriting or disabling Secure/SameSite cookies or TLS verification.
    redirect_pattern=re.compile(r'^'+re.escape(REDIRECT)+r'\?.+$')
    with sync_playwright() as playwright:
        browser=playwright.chromium.launch(headless=True)
        try:
            page=browser.new_page()
            page.route(redirect_pattern,lambda route: route.fulfill(status=200,body='Local callback received.'))
            def log_response(response):
                parsed=urlparse(response.url)
                if parsed.netloc=='localhost:8080' and '/login-actions/' in parsed.path:
                    print(f'Keycloak login-action response: HTTP {response.status}',flush=True)
            page.on('response',log_response)
            page.goto(auth_url,wait_until='domcontentloaded')
            login=page.locator('#kc-form-login')
            login.wait_for(state='visible',timeout=15000)
            action=urljoin(page.url,login.get_attribute('action') or '')
            if urlparse(page.url).netloc!='localhost:8080' or urlparse(action).netloc!='localhost:8080' or urlparse(action).scheme!='http':
                raise DemoFailure('Unexpected local login origin')
            print(f'PASS Local login form for fictional {username}',flush=True)
            page.locator('#username').fill(username)
            page.locator('#password').fill(password)
            page.locator('#kc-login').click()
            try:
                page.wait_for_url(redirect_pattern,timeout=30000)
            except BrowserTimeout:
                # Log only known route classifications and generic markers; never HTML, URL queries or session cookies.
                path=urlparse(page.url).path
                category='login-actions' if '/login-actions/' in path else 'authorization' if path.endswith('/auth') else 'other'
                marker=page.locator('#input-error, #kc-error-message, #kc-form-options').count()
                raise DemoFailure(f'Human callback timeout; route={category}; known form/error markers={marker}')
            target=page.url
        finally:
            browser.close()
    parsed=urlparse(target)
    if (parsed.scheme,parsed.netloc,parsed.path)!=('http','127.0.0.1:8766','/callback'):
        raise DemoFailure('Unexpected OAuth callback (origin or path mismatch)')
    query=parse_qs(parsed.query)
    if query.get('state') != [state] or len(query.get('code',[]))!=1:
        raise DemoFailure('Missing authorization code or mismatched state')
    exchanged=http.post(ENDPOINT+'/token',data={'grant_type':'authorization_code','client_id':'identitybridge-web',
        'code':query['code'][0],'redirect_uri':REDIRECT,'code_verifier':verifier})
    exchanged.raise_for_status()
    print(f'PASS OAuth authorization code/PKCE for fictional {username}',flush=True)
    return exchanged.json()['access_token']


def main(machine_only=False):
    keys=json.loads((ROOT/'.demo/credentials.json').read_text())
    with httpx.Client(timeout=5,follow_redirects=False,trust_env=False) as http:
        for _ in range(90):
            try:
                if http.get(ISSUER+'/.well-known/openid-configuration').status_code==200 and http.get(API+'/health/ready').status_code==200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(2)
        else:
            raise DemoFailure('Local services not ready')
        verify=Introspector(IdentitySettings(ISSUER,ENDPOINT+'/token/introspect',keys['OIDC_CLIENT_SECRET'],local_demo=True))
        admin=service_token(http,'identity-provisioner',keys['PROVISIONER_SECRET'])
        worker=service_token(http,'report-worker',keys['WORKER_SECRET'])
        def request(method,path,token=None,body=None,expect=200):
            headers={'Authorization':'Bearer '+token} if token else {}
            response=http.request(method,API+path,headers=headers,json=body)
            if response.status_code!=expect:
                raise DemoFailure(f'{method} {path}: expected {expect}, got {response.status_code}')
            print(f'PASS {method} {path} -> {expect}',flush=True)
            return response.json()
        # Independent real workload/provisioning proof before attempting browser SSO.
        request('GET','/v1/workload',worker)
        request('GET','/scim/v2/Users',worker,expect=403)
        listing=request('GET','/scim/v2/Users',admin)['Resources']
        fixture=next((u for u in listing if u['externalId']=='live-provisioning-fixture'),None)
        fixture=fixture or request('POST','/scim/v2/Users',admin,{
            'schemas':[USERS],'externalId':'live-provisioning-fixture','userName':'machine-smoke-fixture'},201)
        request('PATCH','/scim/v2/Users/'+fixture['id'],admin,{'schemas':[PATCH],'Operations':[{'op':'replace','path':'active','value':False}]})
        retrieved=request('GET','/scim/v2/Users/'+fixture['id'],admin)
        if retrieved.get('active') is not False:
            raise DemoFailure('Expected deactivated fixture')
        print('PASS Real Keycloak workload identity and SCIM service integration',flush=True)
        if machine_only:
            return
        user_tokens={}
        for username,key,group in [('employee','EMPLOYEE_PASSWORD','employees'),('external-client','CLIENT_PASSWORD','clients'),('auditor','AUDITOR_PASSWORD','auditors')]:
            http.cookies.clear()
            token=human_token(http,username,keys[key]); principal=verify.verify(token)
            print(f'PASS Introspection for fictional {username}',flush=True)
            listing=request('GET','/scim/v2/Users',admin)['Resources']
            existing=next((u for u in listing if u['externalId']==principal.subject),None)
            user=existing or request('POST','/scim/v2/Users',admin,{'schemas':[USERS],'externalId':principal.subject,'userName':username},201)
            request('PATCH','/scim/v2/Users/'+user['id'],admin,{'schemas':[PATCH],'Operations':[{'op':'replace','path':'active','value':True}]})
            request('PATCH','/scim/v2/Groups/'+group,admin,{'schemas':[PATCH],'Operations':[{'op':'add','path':'members','value':[{'value':user['id']}]}]})
            user_tokens[username]=(token,user['id'])
        employee,employee_id=user_tokens['employee']; external,_=user_tokens['external-client']; auditor,_=user_tokens['auditor']
        request('GET','/v1/employee',employee); request('GET','/v1/employee',external,expect=403)
        request('GET','/v1/client',external); request('GET','/v1/workload',worker)
        request('GET','/v1/workload',employee,expect=403); request('GET','/scim/v2/Users',worker,expect=403)
        request('GET','/v1/employee',expect=401)
        request('PATCH','/scim/v2/Users/'+employee_id,admin,{'schemas':[PATCH],'Operations':[{'op':'replace','path':'active','value':False}]})
        request('GET','/v1/employee',employee,expect=403); request('GET','/v1/audit',auditor)
    print('Live local integration passed. No credentials or tokens printed.')


if __name__=='__main__':
    try:
        main(machine_only='--machine-only' in sys.argv)
    except DemoFailure as exc:
        print('Live integration failed:',str(exc))
        raise SystemExit(1)
    except Exception as exc:
        # Avoid library exception URLs that may include a one-time OAuth code.
        print('Live integration failed:',type(exc).__name__)
        raise SystemExit(1)
