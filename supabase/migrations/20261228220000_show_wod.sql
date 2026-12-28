-- WOD tools are optional per athlete. Coaches always have them; the athlete or their coach can turn
-- them on. Which rows someone may change is still decided by the users_update policy.
alter table public.users add column if not exists show_wod boolean not null default false;
grant update (show_wod) on public.users to authenticated;
