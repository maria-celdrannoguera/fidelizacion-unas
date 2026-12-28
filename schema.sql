-- Ejecutar una vez en Supabase > SQL Editor
create table profiles (
  id uuid primary key references auth.users on delete cascade,
  email text not null,
  name text not null default '',
  stamps int not null default 0 check (stamps between 0 and 10),
  coupon text,
  last_checkin timestamptz,
  total_stamps int not null default 0,
  redeemed int not null default 0
);
create table admins (user_id uuid primary key references auth.users on delete cascade);
create table settings (id int primary key default 1 check (id = 1), token text not null, pin text not null);
create table pin_fails (user_id uuid not null, at timestamptz not null default now());

-- Cambia el PIN. El token se genera solo.
insert into settings (token, pin) values (replace(gen_random_uuid()::text, '-', ''), '1234');

create function is_admin() returns boolean language sql security definer set search_path = public as
$$ select exists (select 1 from admins where user_id = auth.uid()) $$;

create function new_profile() returns trigger language plpgsql security definer set search_path = public as
$$ begin
  insert into profiles (id, email, name)
  values (new.id, new.email, left(coalesce(new.raw_user_meta_data->>'name', ''), 60));
  return new;
end $$;
create trigger on_signup after insert on auth.users for each row execute function new_profile();

alter table profiles enable row level security;
alter table admins enable row level security;
alter table settings enable row level security;
alter table pin_fails enable row level security;
create policy read_profile on profiles for select using (id = auth.uid() or is_admin());
create policy read_settings on settings for select using (is_admin());
-- Sin políticas de escritura: los sellos solo cambian mediante estas funciones.

create function add_stamps(p_user uuid, p_delta int) returns void language sql security definer set search_path = public as
$$
  update profiles set
    stamps = greatest(0, least(10, stamps + p_delta)),
    total_stamps = total_stamps + greatest(0, least(10, stamps + p_delta)) - stamps,
    coupon = case when stamps + p_delta >= 10
      then coalesce(coupon, upper(substr(md5(gen_random_uuid()::text), 1, 6))) end
  where id = p_user
$$;
revoke execute on function add_stamps from public, anon, authenticated;

create function check_in(p_token text, p_pin text) returns text language plpgsql security definer set search_path = public as
$$
declare p profiles; s settings;
begin
  select * into p from profiles where id = auth.uid() for update;
  if not found then return 'no_auth'; end if;
  select * into s from settings;
  if p_token is distinct from s.token then return 'bad_token'; end if;
  if (select count(*) from pin_fails where user_id = p.id and at > now() - interval '1 hour') >= 5 then return 'blocked'; end if;
  if p_pin is distinct from s.pin then
    insert into pin_fails (user_id) values (p.id);
    return 'bad_pin';
  end if;
  if p.stamps >= 10 then return 'full'; end if;
  if p.last_checkin > now() - interval '12 hours' then return 'wait'; end if;
  perform add_stamps(p.id, 1);
  update profiles set last_checkin = now() where id = p.id;
  return 'ok';
end $$;

create function admin_adjust(p_user uuid, p_delta int) returns void language plpgsql security definer set search_path = public as
$$ begin
  if not is_admin() then raise exception 'No autorizado'; end if;
  perform add_stamps(p_user, p_delta);
end $$;

create function admin_redeem(p_user uuid) returns void language plpgsql security definer set search_path = public as
$$ begin
  if not is_admin() then raise exception 'No autorizado'; end if;
  update profiles set stamps = 0, coupon = null, redeemed = redeemed + 1 where id = p_user and stamps = 10;
end $$;

-- Para nombrar a la dueña (después de que se registre en la web):
-- insert into admins select id from auth.users where email = 'duena@tusalon.com';
