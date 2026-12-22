"""FastAPI resource server, SCIM subset, access policy and secure audit endpoints."""
import os
import re
import sqlite3
from typing import Annotated

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, StrictBool, StringConstraints, ValidationError

from .auth import IdentitySettings, Introspector, InvalidToken, IdentityUnavailable
from .store import Store, USERS, GROUPS, LIST, PATCH, ERROR

ShortString = Annotated[str, StringConstraints(min_length=1, max_length=128, strip_whitespace=True)]


class UserInput(BaseModel):
    model_config = ConfigDict(extra='forbid')
    schemas: list[str]
    externalId: ShortString
    userName: ShortString
    active: StrictBool = True


class PatchInput(BaseModel):
    model_config = ConfigDict(extra='forbid')
    schemas: list[str]
    Operations: list[dict]


def from_env():
    settings = IdentitySettings(issuer=os.environ['OIDC_ISSUER'],
        introspection_url=os.environ['OIDC_INTROSPECTION_URL'],
        client_secret=os.environ['OIDC_CLIENT_SECRET'],
        local_demo=os.environ.get('LOCAL_DEMO') == 'true')
    return create_app(Store(os.environ.get('DB_PATH','data/identitybridge.sqlite')), Introspector(settings))


def create_app(store, verifier):
    app = FastAPI(title='IdentityBridge IAM Lab', version='0.1.0',
                  description='Reference lab: authenticated APIs, scoped workloads, app-level SCIM provisioning and audit.')

    app.add_middleware(RequestBounds)

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException):
        if request.url.path.startswith('/scim/'):
            return JSONResponse({'schemas':[ERROR],'status':str(exc.status_code),'detail':str(exc.detail)},
                status_code=exc.status_code, media_type='application/scim+json', headers=exc.headers)
        return JSONResponse({'detail':exc.detail}, status_code=exc.status_code, headers=exc.headers)

    @app.exception_handler(sqlite3.Error)
    async def database_error(request, exc):
        return JSONResponse({'detail':'Directory unavailable'},status_code=503)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, exc):
        # Don't echo raw malformed request content from validation exceptions.
        if request.url.path.startswith('/scim/'):
            return JSONResponse({'schemas':[ERROR],'status':'400','detail':'Invalid request'},
                                status_code=400,media_type='application/scim+json')
        return JSONResponse({'detail':'Invalid request'},status_code=422)

    def authenticate(authorization):
        data = (authorization or '').split(' ')
        try:
            if len(data) != 2 or data[0].lower() != 'bearer':
                raise InvalidToken()
            return verifier.verify(data[1])
        except InvalidToken:
            store.record('anonymous','authenticate','deny','invalid_token')
            raise HTTPException(401,'Valid access token required',headers={'WWW-Authenticate':'Bearer'})
        except IdentityUnavailable:
            store.record('anonymous','authenticate','deny','identity_unavailable')
            raise HTTPException(503,'Identity provider unavailable')

    def human_access(authorization, group, action):
        principal = authenticate(authorization)
        if principal.kind != 'human':
            store.record(principal.subject,action,'deny','human_required')
            raise HTTPException(403,'Access denied')
        if not store.decide_human(principal.subject,group,action):
            raise HTTPException(403,'Access denied')
        return principal

    def workload_access(authorization, client, scope, action):
        principal = authenticate(authorization)
        allowed = principal.kind == 'workload' and principal.client_id == client and scope in principal.scopes
        store.record(principal.subject,action,'allow' if allowed else 'deny',
                     'scope_grant' if allowed else 'workload_scope_required')
        if not allowed:
            raise HTTPException(403,'Access denied')
        return principal

    def provision(authorization):
        return workload_access(authorization,'identity-provisioner','identity.provision','scim.authorize')

    def scim_response(body, status=200, headers=None):
        return JSONResponse(body,status_code=status,media_type='application/scim+json',headers=headers)

    def scim_list(resources):
        return scim_response({'schemas':[LIST],'totalResults':len(resources),
                              'startIndex':1,'itemsPerPage':len(resources),'Resources':resources})

    @app.get('/health/live')
    def live():
        return {'status':'alive'}

    @app.get('/health/ready')
    def ready():
        with store.connect() as db:
            db.execute('SELECT 1')
        return {'status':'ready','scope':'directory only'}

    @app.get('/v1/employee')
    def employee(authorization: str | None = Header(None)):
        human_access(authorization,'employees','employee.read')
        return {'resource':'fictional employee portal','decision':'allow'}

    @app.get('/v1/client')
    def client_portal(authorization: str | None = Header(None)):
        human_access(authorization,'clients','client.read')
        return {'resource':'fictional external client portal','decision':'allow'}

    @app.get('/v1/workload')
    def workload(authorization: str | None = Header(None)):
        workload_access(authorization,'report-worker','workload.read','workload.read')
        return {'resource':'fictional background reporting API','decision':'allow'}

    @app.get('/v1/audit')
    def audit(authorization: str | None = Header(None)):
        human_access(authorization,'auditors','audit.read')
        return {'events':store.recent_audit()}

    @app.get('/scim/v2/Users')
    def list_users(request: Request, authorization: str | None = Header(None)):
        provision(authorization)
        if request.query_params:
            raise HTTPException(400,'Filtering and pagination are not implemented in this subset')
        return scim_list(store.users())

    @app.get('/scim/v2/Users/{user_id}')
    def get_user(user_id: str, authorization: str | None = Header(None)):
        provision(authorization)
        user = store.get_user(user_id)
        if not user:
            raise HTTPException(404,'User not found')
        return scim_response(user)

    @app.post('/scim/v2/Users')
    def create_user(body: dict, authorization: str | None = Header(None)):
        actor = provision(authorization)
        try:
            parsed = UserInput.model_validate(body)
        except ValidationError:
            raise HTTPException(400,'Invalid User resource')
        if parsed.schemas != [USERS]:
            raise HTTPException(400,'Unsupported User schema')
        try:
            user = store.create_user(parsed.externalId,parsed.userName,parsed.active,actor.subject)
        except sqlite3.IntegrityError:
            raise HTTPException(409,'User already exists')
        return scim_response(user,201,{'Location':user['meta']['location']})

    def operation(body):
        try:
            patch = PatchInput.model_validate(body)
        except ValidationError:
            raise HTTPException(400,'Invalid PatchOp')
        if patch.schemas != [PATCH] or len(patch.Operations) != 1:
            raise HTTPException(400,'Exactly one PatchOp operation is supported')
        return patch.Operations[0]

    @app.patch('/scim/v2/Users/{user_id}')
    def patch_user(user_id: str, body: dict, authorization: str | None = Header(None)):
        actor = provision(authorization)
        op = operation(body)
        if set(op) != {'op','path','value'} or op['op'] not in ('replace','Replace') or op['path'] != 'active' or type(op['value']) is not bool:
            raise HTTPException(400,'Only boolean active replacement is supported')
        user = store.set_active(user_id,op['value'],actor.subject)
        if not user:
            raise HTTPException(404,'User not found')
        return scim_response(user)

    @app.get('/scim/v2/Groups')
    def list_groups(request: Request, authorization: str | None = Header(None)):
        provision(authorization)
        if request.query_params:
            raise HTTPException(400,'Filtering and pagination are not implemented in this subset')
        return scim_list(store.groups())

    @app.patch('/scim/v2/Groups/{group_id}')
    def patch_group(group_id: str, body: dict, authorization: str | None = Header(None)):
        actor = provision(authorization)
        op = operation(body)
        action = op.get('op')
        if action in ('add','Add') and set(op) == {'op','path','value'} and op['path'] == 'members':
            members = op['value']
            if (not isinstance(members,list) or not 1 <= len(members) <= 50 or
                any(not isinstance(m,dict) or set(m) != {'value'} or not isinstance(m['value'],str)
                    for m in members)):
                raise HTTPException(400,'Invalid members list')
            action, ids = 'add',[m['value'] for m in members]
        elif action in ('remove','Remove') and set(op) == {'op','path'} and isinstance(op['path'],str):
            match = re.fullmatch(r'members\[value eq "([a-zA-Z0-9-]{1,128})"\]',op['path'])
            if not match:
                raise HTTPException(400,'Unsupported member removal filter')
            action, ids = 'remove',[match.group(1)]
        else:
            raise HTTPException(400,'Unsupported Group PatchOp')
        try:
            group = store.change_group(group_id,action,ids,actor.subject)
        except KeyError:
            raise HTTPException(400,'Referenced user does not exist')
        if not group:
            raise HTTPException(404,'Group not found')
        return scim_response(group)

    return app


class RequestBounds:
    """ASGI message-level body limit; no private framework attributes or token echo."""
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            return await self.app(scope, receive, send)

        async def secured_send(message):
            if message['type'] == 'http.response.start':
                headers = [(k,v) for k,v in message.get('headers',[])
                           if k.lower() not in {b'cache-control',b'x-content-type-options'}]
                message = {**message,'headers':headers+[(b'cache-control',b'no-store'),
                                                        (b'x-content-type-options',b'nosniff')]}
            await send(message)

        if scope['method'] in {'POST','PUT','PATCH'}:
            body = bytearray()
            while True:
                message = await receive()
                if message['type'] == 'http.disconnect':
                    return
                if len(body) + len(message.get('body',b'')) > 16384:
                    await JSONResponse({'detail':'Request too large'},status_code=413)(scope,receive,secured_send)
                    return
                body.extend(message.get('body',b''))
                if not message.get('more_body',False):
                    break
            replayed = False
            async def replay():
                nonlocal replayed
                if not replayed:
                    replayed = True
                    return {'type':'http.request','body':bytes(body),'more_body':False}
                return await receive()
            return await self.app(scope,replay,secured_send)
        return await self.app(scope,receive,secured_send)
