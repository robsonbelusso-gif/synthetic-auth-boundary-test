"""Only future authorized isolated runtime. Generates synthetic secrets locally, never logs them."""
import os,re,secrets,sys
from pathlib import Path

def main():
    root=Path(sys.argv[1]); project=sys.argv[2]
    if not re.fullmatch(r'muse_synth_[a-z0-9]{8,32}',project) or root.stat().st_mode&0o077:
        raise ValueError('preflight')
    p,a,r,j=[secrets.token_hex(32) for _ in range(4)]
    host='127.0.0.1'
    db={'POSTGRES_HOST':'/var/run/postgresql','POSTGRES_USER':'supabase_admin','POSTGRES_DB':'postgres','POSTGRES_PASSWORD':p,'PGPASSWORD':p,'POSTGRES_PORT':'5432','PGPORT':'5432','JWT_EXP':'300'}
    auth={'GOTRUE_API_HOST':'127.0.0.1','GOTRUE_API_PORT':'54321','PORT':'54321','API_EXTERNAL_URL':'http://127.0.0.1:54321','GOTRUE_DB_DRIVER':'postgres','GOTRUE_DB_DATABASE_URL':f'postgres://supabase_auth_admin:{a}@{host}:5432/postgres','GOTRUE_SITE_URL':'http://127.0.0.1:54321','GOTRUE_DISABLE_SIGNUP':'false','GOTRUE_JWT_AUD':'authenticated','GOTRUE_JWT_DEFAULT_GROUP_NAME':'authenticated','GOTRUE_JWT_EXP':'300','GOTRUE_JWT_SECRET':j,'GOTRUE_JWT_ISSUER':'http://127.0.0.1:54321','GOTRUE_EXTERNAL_EMAIL_ENABLED':'true','GOTRUE_EXTERNAL_ANONYMOUS_USERS_ENABLED':'true','GOTRUE_MAILER_AUTOCONFIRM':'true','GOTRUE_EXTERNAL_PHONE_ENABLED':'false','GOTRUE_TRACING_ENABLED':'false','GOTRUE_LOG_LEVEL':'warn'}
    rest={'PGRST_DB_URI':f'postgres://authenticator:{r}@{host}:5432/postgres','PGRST_DB_SCHEMAS':'public','PGRST_DB_ANON_ROLE':'anon','PGRST_JWT_SECRET':j,'PGRST_JWT_AUD':'authenticated','PGRST_SERVER_HOST':'127.0.0.1','PGRST_SERVER_PORT':'54323','PGRST_DB_MAX_ROWS':'100','PGRST_ADMIN_SERVER_HOST':'127.0.0.1','PGRST_ADMIN_SERVER_PORT':'3001'}
    for key,values in [('db',db),('auth',auth),('rest',rest)]:
        with (root/(key+'.env')).open('x') as f:
            for k,v in values.items(): f.write(f'{k}={v}\n')
    # exact synthetic roles only; no real DB; passwords hex generated above; stdin load, no command-line values.
    with (root/'bootstrap.private.sql').open('x') as f:
        f.write("DO $$ BEGIN IF current_database()<>'postgres' OR NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='supabase_auth_admin') OR NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='authenticator') OR NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='authenticated') OR NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='anon') OR EXISTS(SELECT 1 FROM pg_roles WHERE rolname IN ('authenticator','authenticated','anon') AND (rolsuper OR rolbypassrls)) THEN RAISE EXCEPTION 'synthetic bootstrap incompatible'; END IF; END $$;\n")
        f.write(f"ALTER ROLE supabase_auth_admin PASSWORD '{a}';\nALTER ROLE authenticator PASSWORD '{r}';\nREVOKE service_role FROM authenticator;\nALTER ROLE authenticator SET statement_timeout='3s';\nDO $$ BEGIN IF EXISTS(SELECT 1 FROM pg_roles WHERE (rolsuper OR rolbypassrls OR rolname='service_role') AND pg_has_role('authenticator',oid,'MEMBER')) THEN RAISE EXCEPTION 'synthetic authenticator role unsafe'; END IF; END $$;\n")
if __name__=='__main__':
    try: main()
    except Exception: print('FAIL synthetic config');sys.exit(1)
