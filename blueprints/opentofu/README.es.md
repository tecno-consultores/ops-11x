<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `opentofu/` — Módulos IaC Solo-Cloud, Backends y Políticas OPA (`ADR-0002`, `REQ-027`–`REQ-030`, `REQ-116`)

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](README.md) · **Español (Espejo 1:1)**

`blueprints/opentofu/` provee módulos OpenTofu `>= 1.8.0` endurecidos para nube pública (`aws`, `azure`) e inventarios `ssh_existing`, junto con políticas Rego v1 para Conftest y pruebas offline `mock_provider`. El aprovisionamiento Proxmox VE on-premise delega exclusivamente en `@sinfallas/mcp-proxmox-rest` según [ADR-0002](../../docs/adr/0002-simplified-hybrid-stack-no-ansible-cloud-tofu.es.md).

## Módulos y Backends de Estado

- `modules/aws/` — Instancias EC2 privadas (IMDSv2 obligatorio, volumen raíz GP3 cifrado y volúmenes EBS con estado adjuntos con `prevent_destroy`), Security Group deny-by-default y `cloud-init` DEB822 ordenado para `ppa:sinfallas/stuff`.
- `modules/azure/` — VMs Linux privadas en Azure (solo SSH, mapeo de ofertas Canonical `noble`/`resolute`, discos administrados privados cifrados adjuntos con `prevent_destroy`), NSG deny-by-default, etiquetas de recursos y `cloud-init` DEB822 ordenado.
- `modules/ssh_existing/` y `modules/inventory_output/` — Adaptadores neutros `hosts_inventory_ini` y `hosts_json` (`2.0.0`) para nodos Linux bare-metal o pre-aprovisionados.
- `backend-gitlab.tf.template`, `backend-s3.tf.template`, `backend-azurerm.tf.template` — Plantillas de backend de estado remoto (cero credenciales embebidas).

## Políticas y Verificación Offline

- `policies/no_public_datastores.rego` — Bloquea puertos públicos de almacenes de datos (`-1`/`all` o puertos explícitos de BD) y recursos AWS RDS / Azure Flexible Server con acceso público.
- `policies/require_encryption_and_imds.rego` y `policies/block_destructive_stateful.rego` — Exigen cifrado, IMDSv2 y bloquean la destrucción accidental de bases de datos o discos con estado.
- Ejecuta `make qa-tofu` dentro de `sinfallas/base-ops-11x` para verificar `tofu fmt`, `tflint`, `tofu test` offline y `conftest test`.
