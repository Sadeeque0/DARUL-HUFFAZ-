-- Keep recoverable confirmation-code values in a private schema.
-- Only the admin-api Edge Function (service role) can read or write this table.
create schema if not exists private;
revoke all on schema private from public, anon, authenticated;
grant usage on schema private to service_role;

create table if not exists private.confirmation_code_secrets (
  confirmation_code_id uuid primary key,
  code text not null,
  created_at timestamptz not null default now()
);

alter table private.confirmation_code_secrets enable row level security;
revoke all on table private.confirmation_code_secrets from public, anon, authenticated;
grant select, insert, update, delete on table private.confirmation_code_secrets to service_role;
