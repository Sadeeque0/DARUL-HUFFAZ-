alter table private.confirmation_codes
  add column if not exists encrypted_code text;

drop function if exists public.admin_create_confirmation_code(text, timestamp with time zone, uuid);

create function public.admin_create_confirmation_code(
  p_code_hash text,
  p_expires_at timestamp with time zone,
  p_created_by uuid,
  p_encrypted_code text
)
returns table(id uuid, created_at timestamp with time zone, expires_at timestamp with time zone)
language plpgsql
security definer
set search_path to ''
as $function$
begin
  if p_encrypted_code is null or length(p_encrypted_code) < 20 then
    raise exception 'Encrypted confirmation code is required';
  end if;
  return query
  insert into private.confirmation_codes(code_hash, encrypted_code, expires_at, created_by)
  values (p_code_hash, p_encrypted_code, p_expires_at, p_created_by)
  returning private.confirmation_codes.id,
            private.confirmation_codes.created_at,
            private.confirmation_codes.expires_at;
end;
$function$;

revoke all on function public.admin_create_confirmation_code(text, timestamp with time zone, uuid, text) from public, anon, authenticated;
grant execute on function public.admin_create_confirmation_code(text, timestamp with time zone, uuid, text) to service_role;

create or replace function public.admin_get_confirmation_code(p_id uuid)
returns text
language sql
stable
security definer
set search_path to ''
as $function$
  select c.encrypted_code
  from private.confirmation_codes as c
  where c.id = p_id
  limit 1;
$function$;

revoke all on function public.admin_get_confirmation_code(uuid) from public, anon, authenticated;
grant execute on function public.admin_get_confirmation_code(uuid) to service_role;
