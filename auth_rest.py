"""Synthetic-only local HTTP harness, no dependencies. NOT executed here."""
import base64
import json
import re
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

AUTH_BASE = 'http://127.0.0.1:54321'
REST_BASE = 'http://127.0.0.1:54323'
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
count = 0
def check(condition):
    global count
    if not condition:
        raise RuntimeError('synthetic check failed')
    count += 1

def main():
    global count
    # Direct Auth + PostgREST only, no API gateway, keys or base URL input.
    if len(sys.argv)!=1: raise RuntimeError('unexpected command arguments')

    def req(path, method='GET', body=None, token=None, prefer=None):
        if not path.startswith(('/auth/v1/', '/rest/v1/')) or '://' in path or path.startswith('//'):
            raise RuntimeError('endpoint outside allowlist')
        if path.startswith('/auth/v1/'):
            url=AUTH_BASE+'/'+path.removeprefix('/auth/v1/')
        elif path.startswith('/rest/v1/'):
            url=REST_BASE+'/'+path.removeprefix('/rest/v1/')
        else: raise RuntimeError('endpoint outside allowlist')
        headers = {'Authorization': 'Bearer '+token} if token else {}
        if body is not None: headers['Content-Type']='application/json'
        if prefer: headers['Prefer']=prefer
        withbody = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(url, data=withbody, method=method, headers=headers)
        try:
            with OPENER.open(request, timeout=6) as res:
                raw=res.read(65537)
                if len(raw)>65536: raise RuntimeError('response too large')
                return res.status, json.loads(raw) if raw else None
        except urllib.error.HTTPError as exc:
            # Do not print body or details of failures.
            return exc.code, None

    def login(email,password):
        code,data=req('/auth/v1/token?grant_type=password','POST',{'email':email,'password':password})
        if code!=200 or not isinstance(data,dict): raise RuntimeError('token failed')
        token=data['access_token']; uid=data['user']['id']
        if not re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',uid): raise RuntimeError('bad identity')
        if not isinstance(token,str) or token.count('.')!=2 or data['user'].get('is_anonymous') is not False:
            raise RuntimeError('not permanent')
        return uid,token

    def identity(label):
        # Reserved example.invalid; credentials ephemeral and only in memory.
        email=label+'-'+secrets.token_hex(8)+'@example.invalid'
        password=secrets.token_urlsafe(32)
        code, _=req('/auth/v1/signup','POST',{'email':email,'password':password})
        if code not in (200,201): raise RuntimeError('signup failed')
        uid,tok=login(email,password)
        return uid,tok,email,password

    def inspected_claims(token, expected_uid, expiry_margin):
        # Decode only to inspect synthetic claims and time, NEVER to authenticate.
        # Every accepted JWT is additionally passed through actual GoTrue user
        # endpoint and PostgREST RLS below. No local claim gives authority.
        part=token.split('.')[1]
        claims=json.loads(base64.urlsafe_b64decode(part+'='*((-len(part))%4)))
        if not isinstance(claims,dict): raise RuntimeError('claims shape')
        session=claims.get('session_id')
        exp=claims.get('exp')
        if (claims.get('sub') != expected_uid or claims.get('role') != 'authenticated'
            or claims.get('is_anonymous') is not False
            or not isinstance(session,str) or not re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',session)
            or type(exp) is not int or exp-time.time() < expiry_margin):
            raise RuntimeError('inspected claims not expected')
        return claims

    A,ta,email_a,password_a=identity('fixture-a')
    B,tb,email_b,password_b=identity('fixture-b')
    initial_b_claims=inspected_claims(tb,B,90)
    check(A!=B and ta!=tb)                                                        # 1 distinct real tokens
    ca,ua=req('/auth/v1/user',token=ta); cb,ub=req('/auth/v1/user',token=tb)
    check(ca==cb==200 and ua['id']==A and ub['id']==B)                             # 2 GoTrue identity
    table='/rest/v1/synthetic_ci_rows'
    ca,ra=req(table,'POST',{'fixture_label':'alpha'},ta,'return=representation')
    cb,rb=req(table,'POST',{'fixture_label':'beta'},tb,'return=representation')
    check(ca==cb==201 and len(ra)==len(rb)==1 and ra[0]['owner']==A and rb[0]['owner']==B) # 3 own insert
    expectedA=ra[0]; expectedB=rb[0]
    check(req(table,token=ta)==(200,[expectedA]) and req(table,token=tb)==(200,[expectedB])) # 4 isolation
    check(req(table+'?owner=eq.'+B,token=ta)==(200,[]) and req(table+'?owner=eq.'+A,token=tb)==(200,[])) # 5 filtered cross
    ca,_=req(table,'POST',{'fixture_label':'alpha','owner':B},ta,'return=representation')
    cb,_=req(table,'POST',{'fixture_label':'beta','owner':A},tb,'return=representation')
    check(ca in (401,403) and cb in (401,403))                                       # 6 cross insert denied
    ca,_=req(table+'?id=eq.'+expectedA['id'],'PATCH',{'fixture_label':'beta'},ta)
    cb,_=req(table+'?id=eq.'+expectedB['id'],'DELETE',token=tb)
    check(ca in (401,403) and cb in (401,403))                                       # 7 no UPDATE/DELETE grant
    c,_=req(table); d,_=req(table,'POST',{'fixture_label':'alpha'})
    check(c in (401,403) and d in (401,403))                                         # 8 anon API denied
    c,data=req('/auth/v1/signup','POST',{'data':{}})
    if c not in (200,201) or not isinstance(data,dict): raise RuntimeError('anon auth failed')
    tg=data['access_token']
    c,user=req('/auth/v1/user',token=tg)
    check(c==200 and user.get('is_anonymous') is True and req(table,token=tg)==(200,[]) and req(table,'POST',{'fixture_label':'alpha'},tg)[0] in (401,403)) # 9 authenticated anonymous denied
    # Change user-editable metadata and REAUTHENTICATE to obtain a new
    # signed JWT that actually includes the malicious metadata.
    malicious={'owner':B,'role':'service_role'}
    old_claims=inspected_claims(ta,A,60)
    c,user_a=req('/auth/v1/user','PUT',{'data':malicious},ta)
    new_a,ta_metadata=login(email_a,password_a)
    current_claims=inspected_claims(ta_metadata,A,60)
    gm,verified_metadata=req('/auth/v1/user',token=ta_metadata)
    c2,rows=req(table,token=ta_metadata)
    c3,cross=req(table+'?owner=eq.'+B,token=ta_metadata)
    c4,_=req(table,'POST',{'fixture_label':'alpha','owner':B},ta_metadata)
    check(c==200 and user_a['id']==A and new_a==A and ta_metadata!=ta
          and current_claims['session_id']!=old_claims['session_id']
          and current_claims.get('user_metadata',{}).get('owner')==B
          and current_claims.get('user_metadata',{}).get('role')=='service_role'
          and gm==200 and verified_metadata['id']==A
          and verified_metadata.get('user_metadata',{}).get('owner')==B
          and verified_metadata.get('user_metadata',{}).get('role')=='service_role'
          and c2==200 and rows==[expectedA] and c3==200 and cross==[]
          and c4 in (401,403) and req(table,token=tb)==(200,[expectedB]))        #10 new signed metadata, owner unaffected
    # Tampered fresh JWT signature: replace first sig char, not final padding bits.
    head,body,sig=ta_metadata.split('.'); sig=('B' if sig[0]=='A' else 'A')+sig[1:]
    c,_=req(table,token='.'.join((head,body,sig)))
    check(c in (401,403))                                                      #11 invalid token

    # Reauthenticate both A and B: logout is tested with a demonstrably active
    # fresh session and the SAME still-unexpired JWT before & after logout.
    a2,ta_logout=login(email_a,password_a)
    b2,tb_control=login(email_b,password_b)
    qa=inspected_claims(ta_logout,A,90)
    qb=inspected_claims(tb_control,B,90)
    ga,vu=req('/auth/v1/user',token=ta_logout)
    gb,wu=req('/auth/v1/user',token=tb_control)
    if not (a2==A and b2==B and ta_logout!=ta_metadata and tb_control!=tb
            and qa['session_id']!=current_claims['session_id']
            and qb['session_id']!=initial_b_claims['session_id']
            and ga==gb==200 and vu['id']==A and wu['id']==B
            and req(table,token=ta_logout)==(200,[expectedA])
            and req(table,token=tb_control)==(200,[expectedB])):
        raise RuntimeError('fresh sessions not proven')
    # Margin recheck immediately before logout; no wait-for-expiry workaround.
    qa_before=inspected_claims(ta_logout,A,90)
    qb_before=inspected_claims(tb_control,B,90)
    t0=time.monotonic()
    c,_=req('/auth/v1/logout?scope=local','POST',{},ta_logout)
    if c not in (200,204): raise RuntimeError('logout failed')
    c,rows=req(table,token=ta_logout)
    d,_=req(table,'POST',{'fixture_label':'alpha'},ta_logout)
    b_response=req(table,token=tb_control)
    # Claim inspection confirms SAME token's expiry remained far in the future,
    # not that the revoked JWT is authenticated/valid. Denial cannot be expiry.
    qa_after=inspected_claims(ta_logout,A,60)
    qb_after=inspected_claims(tb_control,B,60)
    check(time.monotonic()-t0<=25
          and qa_after['session_id']==qa_before['session_id']
          and qa_after['exp']==qa_before['exp']
          and qb_after['session_id']==qb_before['session_id']
          and qb_after['exp']==qb_before['exp']
          and (c in (401,403) or (c==200 and rows==[])) and d in (401,403)
          and b_response==(200,[expectedB]))                                   #12 revoke while unexpired, B unchanged
    if count!=12: raise RuntimeError('check count')
    print('PASS synthetic auth/rest 12 checks')

if __name__ == '__main__':
    try:
        main()
    except Exception:
        # No traceback, response, identity, token or URL output to public logs.
        print('FAIL synthetic auth/rest')
        sys.exit(1)
