<div align="center">

# HexVault

**Una bóveda cifrada y privada para tus archivos, notas, contraseñas y códigos de un solo uso.**
Todo permanece en una carpeta de tu propio equipo, sellado con una contraseña que solo tú conoces.

[![CI](https://github.com/hesamsarian11/hexvault/actions/workflows/ci.yml/badge.svg)](https://github.com/hesamsarian11/hexvault/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-6d7dff.svg)](LICENSE)
![Rust 1.89+](https://img.shields.io/badge/rust-1.89%2B-informational)
![Node 22+](https://img.shields.io/badge/node-22%2B-informational)

[English](README.md) · [简体中文](README.zh-CN.md) · **Español**

</div>

---

## Contenido

- [Por qué HexVault](#por-qué-hexvault)
- [Funciones](#funciones)
- [Seguridad de un vistazo](#seguridad-de-un-vistazo)
- [Inicio rápido](#inicio-rápido)
- [Verificación en dos pasos](#verificación-en-dos-pasos)
- [Códigos de autenticación para tus inicios de sesión](#códigos-de-autenticación-para-tus-inicios-de-sesión)
- [Línea de comandos](#línea-de-comandos)
- [Arquitectura](#arquitectura)
- [Estructura del proyecto](#estructura-del-proyecto)
- [Desarrollo](#desarrollo)
- [Preguntas frecuentes](#preguntas-frecuentes)
- [Licencia](#licencia)

## Por qué HexVault

- **Local primero.** Sin cuenta, sin servidor, sin sincronización. Tus datos son una carpeta que puedes respaldar como cualquier otra.
- **Pequeño y auditable.** Un único núcleo en Rust hace toda la criptografía. La interfaz del navegador no hace ninguna.
- **Honesto sobre sus límites.** [SECURITY.md](SECURITY.md) explica de qué protege y de qué no.

## Funciones

| Área | Qué incluye |
| --- | --- |
| **Bóveda** | Archivos de cualquier tamaño (en bloques sellados de 1 MiB), notas, contraseñas y registros con etiquetas |
| **Acceso** | Derivación de clave con Argon2id; **verificación en dos pasos** opcional con app autenticadora y códigos de recuperación |
| **Inicios de sesión** | Generador de contraseñas, indicador de fortaleza, **códigos de un solo uso en vivo** junto a cada acceso, revisión de salud de contraseñas |
| **Organización** | Favoritos, recientes, carpetas, etiquetas, búsqueda, orden |
| **Seguridad** | Bloqueo automático con cuenta atrás, bloqueo al ocultar la pestaña, borrado del portapapeles, comprobación de integridad |
| **Portabilidad** | Paquetes `.hvault` protegidos con contraseña para exportar e importar |
| **Interfaz** | Temas claro y oscuro sobrios, atajos de teclado, adaptada a pantallas pequeñas |

## Seguridad de un vistazo

| Protege contra | **No** protege contra |
| --- | --- |
| Alguien que copia la carpeta de la bóveda sin conocer la contraseña | Malware que se ejecuta como tú mientras la bóveda está desbloqueada |
| Datos manipulados, truncados o intercambiados (cada bloque y el catálogo están autenticados) | Olvidar la contraseña. No hay puerta trasera ni clave de recuperación |
| Parámetros de derivación de clave débiles o abusivos en un archivo manipulado | Quien te vea escribir la contraseña, o una sesión desbloqueada robada |
| Que un código de un solo uso capturado se reutilice en el inicio de sesión web | Un segundo factor que cambie el cifrado en sí. Ver [más abajo](#verificación-en-dos-pasos) |

Criptografía: Argon2id (por defecto 64 MiB y 3 pasadas; mínimo 19 MiB y 2 pasadas), HKDF-SHA256, XChaCha20-Poly1305. Lee [SECURITY.md](SECURITY.md) antes de confiarle algo que no puedas perder.

## Inicio rápido

Necesitas Rust 1.89 o superior y Node 22 o superior.

```sh
# 1. Compila la línea de comandos
cargo build --release -p hexvault-cli

# 2. Compila la interfaz del navegador
cd web && npm install && npm run build && cd ..

# 3. Ejecuta ambas desde un solo proceso
./target/release/hexvault web --data-dir ~/HexVault --ui-dir web/dist
```

Abre <http://127.0.0.1:7878>, crea una bóveda y añade tu primer elemento **desde una categoría** de la barra lateral (Contraseñas, Notas, Registros o Archivos).

Para desarrollar la interfaz con recarga en caliente:

```sh
./target/release/hexvault web --data-dir ~/HexVault   # API en 127.0.0.1:7878
cd web && npm run dev                                 # interfaz en 127.0.0.1:5173
```

## Verificación en dos pasos

Abre **Security → Two-step verification** y pulsa *Set up*.

1. Añade la clave mostrada a una app autenticadora (Proton Authenticator, Aegis, 2FAS, Google Authenticator).
2. Escribe el código de 6 dígitos para confirmar. HexVault muestra **ocho códigos de recuperación una sola vez**. Guárdalos sin conexión.
3. A partir de ahí, desbloquear en el navegador pide la contraseña y luego un código.

Cómo se comporta:

- TOTP estándar (RFC 6238). Los códigos erróneos se rechazan con comparación en tiempo constante; un código ya usado no puede reutilizarse; cinco códigos erróneos terminan la sesión.
- Cada código de recuperación funciona una vez y solo se guarda como hash.
- Desactivarlo requiere un código actual o uno de recuperación.

> **Alcance, sin rodeos.** El segundo paso protege la interfaz web y la API local. **No** es una segunda clave de cifrado. Quien copie la carpeta de la bóveda y conozca la contraseña aún puede abrirla con otro programa. Detalles en [SECURITY.md](SECURITY.md).

## Códigos de autenticación para tus inicios de sesión

Pega la clave de configuración de un sitio (o su enlace `otpauth://`) en una entrada de contraseña. HexVault mostrará el código en vivo con cuenta atrás, en la entrada y en la página **Authenticator**. Se admiten claves SHA-1, SHA-256 y SHA-512 con 6 a 8 dígitos. La clave vive en el contenido sellado de la entrada, nunca en metadatos buscables.

## Línea de comandos

Las contraseñas nunca son argumentos de la línea de comandos.

```sh
hexvault vault create ~/Documents/personal.hvault --label Personal
hexvault file import ~/Documents/personal.hvault ~/Downloads/report.pdf --folder taxes
hexvault note add ~/Documents/personal.hvault --title Letter --body-file letter.txt
hexvault password generate
hexvault password add ~/Documents/personal.hvault --title Mail --username ada --generate
hexvault record add ~/Documents/personal.hvault --title Bank --field branch=north --secret pin=0000
hexvault doctor ~/Documents/personal.hvault --verify
hexvault package export ~/Documents/personal.hvault ~/Backups/personal.hvault
```

`hexvault web` escucha en `127.0.0.1:7878`. Enlazar a otra dirección exige `--allow-remote`, y entonces se confía en todo cliente que alcance el puerto. Las sesiones caducan tras 15 minutos de inactividad por defecto (`--session-minutes`).

## Arquitectura

```text
 Navegador (React)               hexvault web (Rust, solo loopback)          Disco
┌──────────────────┐  HTTP/JSON  ┌─────────────────────────────────┐   ┌─────────────────┐
│ Sin criptografía │ ──────────▶ │ sesión + segundo paso + API     │   │ carpeta bóveda  │
│ Muestra los datos│ ◀────────── │ core: notas, accesos, TOTP      │ ─▶│ bloques sellados│
│ que abres        │             │ storage: Argon2id, XChaCha20    │   │ catálogo sellado│
└──────────────────┘             └─────────────────────────────────┘   └─────────────────┘
```

## Estructura del proyecto

| Ruta | Función |
| --- | --- |
| `crates/hexvault-crypto` | Argon2id, HKDF, XChaCha20-Poly1305, códigos HMAC de un solo uso. El único crate que llama a bibliotecas criptográficas |
| `crates/hexvault-storage` | Bóveda en directorio, bloques en streaming, paquetes, comprobación de integridad |
| `crates/hexvault-core` | Notas, contraseñas, registros, claves del autenticador, búsqueda, segundo paso |
| `crates/hexvault-web` | API HTTP local y servidor estático de la interfaz |
| `crates/hexvault-cli` | El binario `hexvault` |
| `web/` | Interfaz del navegador (Vite, React, TypeScript) |
| `docs/` | [Formato en disco](docs/FORMAT.md), [notas de instalación](docs/INSTALL.md), registros de decisiones |

## Desarrollo

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

cd web && npm test && npm run build
```

Las pruebas usan el mínimo de derivación de clave (19 MiB, t=2). Es el mismo Argon2id, no una evasión. Consulta [CONTRIBUTING.md](CONTRIBUTING.md).

## Preguntas frecuentes

**¿Puedo recuperar la bóveda si olvido la contraseña?** No. Ese es el objetivo. Guarda la contraseña en un lugar seguro.

**¿El navegador ve mi clave?** No. La clave permanece en el proceso de Rust. La página solo recibe los datos que abres.

**¿El segundo paso es una segunda clave de cifrado?** No. Protege el inicio de sesión web. Ver [Verificación en dos pasos](#verificación-en-dos-pasos).

**¿Puede comprobar mis contraseñas contra filtraciones conocidas?** No. La revisión de salud se ejecuta sin conexión en memoria y no puede saber de filtraciones.

**¿Puedo usarlo en otro equipo?** Exporta un paquete, muévelo e impórtalo allí.

## Licencia

[MIT](LICENSE) © 2026 HexVault contributors.
