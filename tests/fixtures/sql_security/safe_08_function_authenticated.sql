-- SAFE
CREATE FUNCTION public.private_rpc()
RETURNS void
LANGUAGE sql
SECURITY DEFINER
SET search_path = ''
AS $$ SELECT 1; $$;
GRANT EXECUTE ON FUNCTION public.private_rpc() TO authenticated;
