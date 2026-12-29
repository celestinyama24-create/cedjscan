-- VULN DB-003
CREATE OR REPLACE FUNCTION public.lookup_user(user_id uuid)
RETURNS text
LANGUAGE sql
SECURITY DEFINER
AS $body$
    SELECT email FROM auth.users WHERE id = user_id;
$body$;
