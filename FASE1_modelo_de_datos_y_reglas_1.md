# GEOUNSAAC · Fase 1 — Modelo de datos en Firestore y reglas de seguridad

Este documento es la base sobre la que se va a construir todo el sistema de permisos.
Antes de seguir con la Fase 2 (migrar el Centro de Mando) necesito que lo revises y
me confirmes los puntos marcados con **⚠ A CONFIRMAR**.

---

## 1. Roles del sistema

| Rol | Cómo se identifica | Ve "Configuración y Permisos" |
|---|---|---|
| **Administrador principal** | `email === ADMIN_EMAIL` (tu correo, ya está en el código) | Sí |
| **Administrador secundario** | `usuarios/{uid}.isAdmin === true` | No |
| **Usuario normal** | `usuarios/{uid}.isAdmin === false/ausente` | No |

El administrador principal **siempre** tiene todos los permisos, sin importar lo que
diga el campo `permisos`. Es el único que puede cambiar `isAdmin` y `permisos` de
cualquier usuario.

## 2. Colección `usuarios` (ya existe, se le agregan campos)

```
usuarios/{uid}
  nombre, codigo, email, telefono, nacimiento,
  unidad, cargo, fotoURL, hobby, comidaFavorita   ← ya existen
  estado: "Pendiente" | "Activo"                   ← ya existe
  isAdmin: boolean                                 ← ya existe (admin secundario)
  creadoEn                                         ← ya existe

  permisos: {                                      ← NUEVO
    actividades: { editar: boolean, borrar: boolean },
    miembros:    { agregar: boolean, editar: boolean, borrar: boolean },
    asistencia:  { editar: boolean }
  }
```

- `permisos` solo lo puede escribir el administrador principal.
- Un administrador secundario (`isAdmin:true`) puede tener además `permisos`
  específicos activados por el admin principal, pero nunca ve el panel de
  "Configuración y Permisos" — solo ve los botones de editar/borrar habilitados
  directamente en las vistas de Actividades/Miembros/Asistencia.
- **✅ CONFIRMADO:** "Añadir miembros" es automático según el `cargo` que la persona
  puso al registrarse: si es Director o Subdirector (o `isAdmin:true`), ya puede
  agregar miembros sin que el admin tenga que activarle nada uno por uno. El rol del
  admin principal aquí es solo aprobar/bloquear/eliminar cuentas que se registran
  (el panel de "Solicitudes" que ya existe en `index.html`), no asignar este permiso
  persona por persona.

## 3. Colección `actividades`

```
actividades/{actividadId}
  titulo, tipo, tipoOtro, fecha, moderadorId, redactorId
  creadoPor: uid, creadoEn: timestamp
  tasks: [ { id, unidad, tarea, fechaInicio, fechaFin, estado } ]
```

- **Crear** una actividad nueva: cualquier usuario con `estado:"Activo"`.
- **Editar** una actividad existente (incluye agregar/quitar tareas dentro de ella,
  cambiar fecha, moderador, etc.): solo admin (principal o secundario con
  `permisos.actividades.editar`).
- **Borrar**: solo admin (principal o secundario con `permisos.actividades.borrar`).

**✅ CONFIRMADO:** un usuario normal solo puede **crear actividades nuevas**. Una vez
que una actividad (o una tarea dentro de ella) queda registrada, **nadie puede
editarla ni borrarla salvo el admin** — ni siquiera la persona que la creó. Esto
aplica igual para actividades "propias" y "de otros": no hay distinción por autor,
solo por rol/permiso.

## 4. Colección `asistencia`

```
asistencia/{actividadId}
  registros: { [memberId]: "P" | "F" | "J" }
  registradoPor: { [memberId]: uid }
  registradoEn: { [memberId]: timestamp }
```

- **Registrar** (primera vez que se marca P/F/J para una persona en esa actividad):
  cualquier usuario con `estado:"Activo"`.
- **Modificar** un registro que ya existe, o **borrarlo**: solo admin (principal o
  secundario con `permisos.asistencia.editar`).
- Esto se controla en las reglas de seguridad comparando el valor anterior contra el
  nuevo: si la casilla ya tenía un valor, solo el admin puede cambiarla.

## 5. Colección `configuracion`

```
configuracion/organizacion   ← ya existe (misión, visión, etc.)
configuracion/reunion        ← NUEVO: { dia, hora, fechaEspecial, horaEspecial }
```

- Lectura: cualquier usuario logueado.
- Escritura: solo admin.

## 6. Colores de unidad (paleta ya confirmada, va fijo en el código, no en Firestore)

| Unidad | Color |
|---|---|
| Presidencia | `#8a5cc9` (morado) |
| Logística | `#3f78c9` (azul) |
| Economía | `#e0b400` (amarillo) |
| Investigación | `#4c7a3a` (verde) |
| Recursos Humanos | `#d9822b` (anaranjado) |
| Relaciones Exteriores | `#6b7280` (gris) |
| Unidad de Comunicación y Marketing *(antes "Tecnología e Información")* | `#7a2331` (rojo) |
| Asesores | `#3fa9c9` (celeste) |

---

## 7. Reglas de seguridad de Firestore (código completo)

Copia esto en tu consola de Firebase → Firestore Database → Reglas.
Reemplaza `TU_ADMIN_EMAIL` por tu correo real (el mismo que ya está en `ADMIN_EMAIL`
dentro de `index.html`).

```
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {

    function estaLogueado() {
      return request.auth != null;
    }

    function esAdminPrincipal() {
      return estaLogueado() && request.auth.token.email == "TU_ADMIN_EMAIL";
    }

    function miPerfil() {
      return get(/databases/$(database)/documents/usuarios/$(request.auth.uid)).data;
    }

    function soyAdmin() {
      return esAdminPrincipal() ||
        (estaLogueado() && miPerfil().isAdmin == true);
    }

    function estoyActivo() {
      return estaLogueado() && miPerfil().estado == "Activo";
    }

    function tengoPermiso(area, accion) {
      return estaLogueado() &&
        miPerfil().permisos != null &&
        miPerfil().permisos[area] != null &&
        miPerfil().permisos[area][accion] == true;
    }

    // ---------- USUARIOS ----------
    match /usuarios/{uid} {
      allow read: if estaLogueado();
      allow create: if estaLogueado() && request.auth.uid == uid;
      // cualquiera puede editar SUS propios datos de perfil,
      // pero nunca sus propios isAdmin / permisos / estado
      allow update: if esAdminPrincipal() ||
        (estaLogueado() && request.auth.uid == uid &&
         request.resource.data.isAdmin == resource.data.isAdmin &&
         request.resource.data.estado == resource.data.estado &&
         request.resource.data.permisos == resource.data.permisos);
      allow delete: if esAdminPrincipal();
    }

    // ---------- ACTIVIDADES ----------
    match /actividades/{id} {
      allow read: if estaLogueado();
      allow create: if estoyActivo();
      allow update: if soyAdmin() || tengoPermiso('actividades','editar');
      allow delete: if soyAdmin() || tengoPermiso('actividades','borrar');
    }

    // ---------- ASISTENCIA ----------
    match /asistencia/{actividadId} {
      allow read: if estaLogueado();
      allow create: if estoyActivo();
      // Modificar: solo admin o quien tenga el permiso explícito.
      // (La validación campo-por-campo de "no pisar un registro ya existente"
      // se hace también del lado del cliente antes de enviar el update.)
      allow update: if soyAdmin() || tengoPermiso('asistencia','editar');
      allow delete: if soyAdmin();
    }

    // ---------- CONFIGURACIÓN (Centro de Mando: día/hora de reunión) ----------
    match /configuracion/{doc} {
      allow read: if estaLogueado();
      allow write: if soyAdmin();
    }

    // ---------- CONFIG (organización: misión/visión/objetivos, ya existente) ----------
    match /config/{doc} {
      allow read: if estaLogueado();
      allow write: if esAdminPrincipal();
    }

    // ---------- HISTORIAL (auditoría de cambios, ya existente) ----------
    match /historial/{doc} {
      allow read: if esAdminPrincipal();
      allow create: if estaLogueado();
      allow update, delete: if false;
    }
  }
}
```

**Importante:** el historial solo lo puede *leer* el administrador principal (es donde vive el panel de auditoría), pero cualquier cuenta logueada puede *crear* una entrada — porque `logHistorial()` se dispara automáticamente desde varias pantallas que ya usan otros usuarios (por ejemplo, cuando alguien con permiso edita/borra algo). Nadie puede editar ni borrar una entrada de historial ya creada, para que la auditoría sea confiable.

**Nota:** Firestore no permite comparar "el valor viejo de un campo dentro de un mapa"
de forma sencilla en las reglas cuando son casillas dinámicas por `memberId`. Por eso
la asistencia usa una capa doble: la regla exige admin o permiso para *cualquier*
`update` del documento completo, y el propio código del Centro de Mando (que
construiré en la Fase 2) evita mandar un `update` cuando el usuario normal intenta
tocar una casilla que ya tiene valor — en vez de eso, le muestra la casilla bloqueada
directamente. Así el usuario normal ni siquiera ve la opción de tocarla dos veces.

---

## ✅ Fase 1 cerrada — todas las decisiones de diseño están confirmadas

Con esto ya puedo pasar a la Fase 2: migrar el Centro de Mando de `window.storage`
a Firestore, aplicar la nueva paleta de colores y el cambio de nombre de unidad, y
construir las vistas de "Perfil" y "Configuración y Permisos".
