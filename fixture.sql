-- New synthetic test only, not any application schema. Apply after actual GoTrue migrations.
BEGIN;
CREATE ROLE synthetic_session_reader NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
CREATE SCHEMA synthetic_private;
REVOKE ALL ON SCHEMA synthetic_private FROM PUBLIC,anon,authenticated;
GRANT USAGE ON SCHEMA synthetic_private TO authenticated,synthetic_session_reader;
GRANT USAGE ON SCHEMA auth TO synthetic_session_reader;
GRANT SELECT(id,user_id) ON auth.sessions TO synthetic_session_reader;
GRANT SELECT(id,is_anonymous) ON auth.users TO synthetic_session_reader;
GRANT EXECUTE ON FUNCTION auth.uid(),auth.jwt() TO synthetic_session_reader;
CREATE FUNCTION synthetic_private.live_permanent_session()
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = ''
AS $$
 SELECT COALESCE(auth.uid() IS NOT NULL
 AND (auth.jwt()->>'is_anonymous')='false'
 AND EXISTS (
   SELECT 1 FROM auth.sessions s JOIN auth.users u ON u.id=s.user_id
   WHERE s.id::text=auth.jwt()->>'session_id' AND s.user_id=auth.uid()
   AND NOT u.is_anonymous
 ),false)
$$;
-- Ownership transfer needs CREATE on schema, immediately revoked afterward.
GRANT CREATE ON SCHEMA synthetic_private TO synthetic_session_reader;
ALTER FUNCTION synthetic_private.live_permanent_session() OWNER TO synthetic_session_reader;
REVOKE CREATE ON SCHEMA synthetic_private FROM synthetic_session_reader;
REVOKE ALL ON FUNCTION synthetic_private.live_permanent_session() FROM PUBLIC,anon,authenticated;
GRANT EXECUTE ON FUNCTION synthetic_private.live_permanent_session() TO authenticated;
CREATE TABLE public.synthetic_ci_rows (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 owner uuid NOT NULL DEFAULT auth.uid(),
 fixture_label text NOT NULL CHECK(fixture_label IN ('alpha','beta'))
);
ALTER TABLE public.synthetic_ci_rows ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.synthetic_ci_rows FORCE ROW LEVEL SECURITY;
REVOKE ALL ON public.synthetic_ci_rows FROM PUBLIC,anon,authenticated;
GRANT SELECT,INSERT ON public.synthetic_ci_rows TO authenticated;
CREATE POLICY synthetic_select ON public.synthetic_ci_rows FOR SELECT TO authenticated
 USING(owner=auth.uid() AND synthetic_private.live_permanent_session());
CREATE POLICY synthetic_insert ON public.synthetic_ci_rows FOR INSERT TO authenticated
 WITH CHECK(owner=auth.uid() AND synthetic_private.live_permanent_session());
-- Fail closed on broad grants; don't change actual Auth ACL to make the test pass.
DO $$ BEGIN
 IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname IN ('anon','authenticated','authenticator','synthetic_session_reader') AND (rolsuper OR rolbypassrls))
 OR EXISTS(SELECT 1 FROM pg_roles WHERE rolname='synthetic_session_reader' AND (rolcanlogin OR rolcreaterole OR rolcreatedb OR rolinherit))
 OR pg_has_role('authenticated','synthetic_session_reader','MEMBER')
 OR pg_has_role('anon','synthetic_session_reader','MEMBER')
 OR has_table_privilege('authenticated','auth.users','SELECT') OR has_table_privilege('authenticated','auth.sessions','SELECT')
 OR has_any_column_privilege('authenticated','auth.users','SELECT') OR has_any_column_privilege('authenticated','auth.sessions','SELECT')
 OR has_table_privilege('anon','auth.users','SELECT') OR has_table_privilege('anon','auth.sessions','SELECT')
 OR has_any_column_privilege('anon','auth.users','SELECT') OR has_any_column_privilege('anon','auth.sessions','SELECT')
 OR has_schema_privilege('synthetic_session_reader','synthetic_private','CREATE')
 OR has_function_privilege('anon','synthetic_private.live_permanent_session()','EXECUTE')
 THEN RAISE EXCEPTION 'synthetic ACL preflight failed'; END IF;
END $$;
COMMIT;
