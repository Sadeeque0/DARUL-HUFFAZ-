-- Keep recoverable confirmation-code values in a locked-down table.
-- RLS is enabled and only the admin-api Edge Function's service role can access it.
create table if not exists public.confirmation_code_secrets (
  confirmation_code_id uuid primary key,
  code text not null,
  created_at timestamptz not null default now()
);

alter table public.confirmation_code_secrets enable row level security;
revoke all on table public.confirmation_code_secrets from public, anon, authenticated;
grant select, insert, update, delete on table public.confirmation_code_secrets to service_role;
