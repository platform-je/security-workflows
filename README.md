# security-workflows

Workflows de seguridad que un ruleset de la organización exige en los PRs de todos los repos. Ningún repo necesita copiar estos archivos.

## Workflows

| Workflow | Qué revisa | Cuándo falla |
| --- | --- | --- |
| `snyk-container.yml` | La imagen base de la última etapa de cada Dockerfile | El PR cambia la imagen base y la nueva tiene más vulnerabilidades críticas o altas que la anterior. Un Dockerfile nuevo se compara contra cero. |

Si el PR no cambia la imagen base, el check pasa sin escanear. Las dependencias y el código los cubren los checks nativos de Snyk (`security/snyk` y `code/snyk`).

## Configuración en la organización

| Tipo | Nombre | Valor |
| --- | --- | --- |
| Secret de Actions | `SNYK_TOKEN` | Token de Snyk |
| Variable de Actions | `SNYK_API` | URL de la API de Snyk, por ejemplo `https://api.us.snyk.io` |
| Variable de Actions | `SNYK_ORG` | Slug de la organización en Snyk |

## Límites conocidos

- Solo se escanea la imagen base, no la imagen construida.
- La imagen debe poder descargarse sin credenciales desde el runner.
- Los PRs desde forks no reciben el secret, así que fallan si cambian la imagen base.

## Pruebas

```sh
python3 -m unittest discover tests
```
