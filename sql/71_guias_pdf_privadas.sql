-- =============================================================================
-- 71 · Guías en PDF del personal (almacenamiento privado)
-- =============================================================================
-- Las guías de Estudiante y Docente son públicas (carpeta guias/ del sitio).
-- Las del personal (Director, Regente, Secretaría, Preceptor) viven en un bucket
-- PRIVADO «guias»: cada persona baja solo la de su rol; el Director las sube.
--   guia-admin.pdf · guia-regente.pdf · guia-secretaria.pdf · guia-preceptor.pdf
-- =============================================================================

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('guias', 'guias', false, 10485760, array['application/pdf'])
on conflict (id) do update
  set public = false, file_size_limit = 10485760, allowed_mime_types = array['application/pdf'];

-- Rol de quien está logueado (solo cuentas activas); null si no hay sesión
create or replace function public.mi_rol_activo()
returns text language sql stable security definer set search_path = public as $$
  select case when lower(p.rol) = 'administrador' then 'admin' else lower(p.rol) end
  from public.profiles p
  where p.id = auth.uid()
    and upper(coalesce(p.estado, 'ACTIVO')) = 'ACTIVO';
$$;
revoke all on function public.mi_rol_activo() from public, anon;
grant execute on function public.mi_rol_activo() to authenticated;

drop policy if exists guias_leer on storage.objects;
create policy guias_leer on storage.objects for select to authenticated
  using (
    bucket_id = 'guias'
    and (
      public.es_admin()
      or name = 'guia-' || coalesce(public.mi_rol_activo(), '-') || '.pdf'
    )
  );

drop policy if exists guias_subir on storage.objects;
create policy guias_subir on storage.objects for insert to authenticated
  with check (bucket_id = 'guias' and public.es_admin());

drop policy if exists guias_reemplazar on storage.objects;
create policy guias_reemplazar on storage.objects for update to authenticated
  using (bucket_id = 'guias' and public.es_admin())
  with check (bucket_id = 'guias' and public.es_admin());

drop policy if exists guias_borrar on storage.objects;
create policy guias_borrar on storage.objects for delete to authenticated
  using (bucket_id = 'guias' and public.es_admin());
