-- usage.sql : एडमिन के आँकड़ों के लिए (Supabase → SQL Editor में एक बार चलाइए)
-- ये सिर्फ़ गिनती/सूची पढ़ते हैं, कोई डेटा नहीं बदलते। दोबारा चलाने पर भी कोई हानि नहीं।
-- सुरक्षा: हर फ़ंक्शन के अंदर जाँच है कि पूछने वाला सुपर एडमिन है या "शिक्षक प्रबंधन" अधिकार वाला को-एडमिन।
-- शिक्षक या बिना लॉगिन वाले इन्हें बुला भी नहीं सकते (नीचे revoke/grant देखिए)।

create index if not exists teacher_usage_last_at_idx on public.teacher_usage (last_at);

-- 0) कौन देख सकता है
create or replace function public._can_see_teachers()
returns boolean
language sql stable security definer
set search_path = public
as $$
  select exists (
    select 1 from public.profiles p
    where p.id = auth.uid()
      and coalesce(p.is_blocked, false) = false
      and (p.role = 'superadmin'
           or (p.role = 'coadmin' and (p.permissions ->> 'teachers') = 'true'))
  );
$$;

-- 1) हर सुविधा: कितने शिक्षक, कुल कितनी बार, आज कितने शिक्षक
create or replace function public.usage_by_tab()
returns table (tab text, teachers bigint, total bigint, today bigint)
language plpgsql stable security definer
set search_path = public
as $$
begin
  if not public._can_see_teachers() then
    raise exception 'अनुमति नहीं है';
  end if;
  return query
    select u.tab::text,
           count(distinct u.user_id),
           coalesce(sum(u.n), 0)::bigint,
           count(distinct u.user_id) filter (
             where (u.last_at::timestamptz at time zone 'Asia/Kolkata')::date
                 = (now() at time zone 'Asia/Kolkata')::date)
    from public.teacher_usage u
    group by u.tab
    order by 3 desc;
end;
$$;

-- 2) शिक्षकों की सूची (25 प्रति पन्ना), चाहें तो एक सुविधा या "आज" से छानकर
create or replace function public.usage_users(
  p_tab text default null,
  p_since date default null,
  p_sort text default 'last',
  p_limit int default 25,
  p_offset int default 0)
returns table (user_id uuid, full_name text, school text, block text, mobile text,
               n bigint, last_at timestamptz, total bigint)
language plpgsql stable security definer
set search_path = public
as $$
begin
  if not public._can_see_teachers() then
    raise exception 'अनुमति नहीं है';
  end if;
  return query
    with g as (
      select u.user_id as uid,
             sum(u.n)::bigint as cnt,
             max(u.last_at)::timestamptz as lastat
      from public.teacher_usage u
      where (p_tab is null or u.tab::text = p_tab)
        and (p_since is null
             or (u.last_at::timestamptz at time zone 'Asia/Kolkata')::date >= p_since)
      group by u.user_id
    )
    select g.uid,
           p.full_name::text, p.school::text, p.block::text, p.mobile::text,
           g.cnt, g.lastat,
           count(*) over ()
    from g
    join public.profiles p on p.id = g.uid
    order by case when p_sort = 'n' then g.cnt end desc nulls last,
             g.lastat desc nulls last,
             p.full_name
    limit greatest(least(coalesce(p_limit, 25), 100), 1)
    offset greatest(coalesce(p_offset, 0), 0);
end;
$$;

-- 3) एक शिक्षक की सुविधा-वार गिनती
create or replace function public.usage_of_user(p_user uuid)
returns table (tab text, n bigint, last_at timestamptz)
language plpgsql stable security definer
set search_path = public
as $$
begin
  if not public._can_see_teachers() then
    raise exception 'अनुमति नहीं है';
  end if;
  return query
    select u.tab::text, u.n::bigint, u.last_at::timestamptz
    from public.teacher_usage u
    where u.user_id = p_user
    order by u.n desc;
end;
$$;

-- सुरक्षा: सिर्फ़ लॉगिन किए हुए लोग बुला सकें (और ऊपर की जाँच अलग से है)
revoke all on function public._can_see_teachers() from public, anon, authenticated;
revoke all on function public.usage_by_tab() from public, anon;
revoke all on function public.usage_users(text, date, text, int, int) from public, anon;
revoke all on function public.usage_of_user(uuid) from public, anon;
grant execute on function public.usage_by_tab() to authenticated;
grant execute on function public.usage_users(text, date, text, int, int) to authenticated;
grant execute on function public.usage_of_user(uuid) to authenticated;

-- ---------------------------------------------------------------------------
-- वैकल्पिक (ऊपर वाला चलाने के बाद, अलग से): "आज सक्रिय" की संख्या असल में कहाँ से आती है, यह देखने के लिए
--   select pg_get_functiondef('public.analytics_summary'::regproc);
-- इसका नतीजा (लंबा लिखा कोड) मुझे भेज दीजिए, तो "आज सक्रिय" की सूची उसी स्रोत से बना दूँगा।
-- ---------------------------------------------------------------------------
