-- SAFE
CREATE OR REPLACE FUNCTION public.safe_lookup(user_id uuid)
RETURNS text
LANGUAGE sql
SECURITY DEFINER
SET search_path = ''
AS $body$
    SELECT email FROM auth.users WHERE id = user_id;
$body$;
