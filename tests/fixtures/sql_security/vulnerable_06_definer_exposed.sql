-- VULN DB-003 DB-005
CREATE OR REPLACE FUNCTION public.reset_profile(user_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
AS $function$
BEGIN
    UPDATE public.profiles SET reset_at = now() WHERE id = user_id;
END;
$function$;
GRANT EXECUTE ON FUNCTION public.reset_profile(uuid) TO anon;
