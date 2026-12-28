-- The shared clock for group WODs, in milliseconds. Phones disagree by seconds, so each one
-- measures how far it is from this and starts at the same real moment.
create function public.server_time() returns double precision
language sql volatile set search_path = '' as $$ select extract(epoch from clock_timestamp())::double precision * 1000 $$;
revoke all on function public.server_time() from public, anon;
grant execute on function public.server_time() to authenticated;
