# security-workflows

Workflows de seguridad que un ruleset de la organización exige en los PRs de todos los repos. Ningún repo necesita copiar estos archivos.

## Workflows

`container-security.yml` tiene dos jobs, y cada uno es un check del PR:

| Job | Qué revisa | Cuándo falla |
| --- | --- | --- |
| Base image scan (Snyk) | La imagen base de la última etapa de cada Dockerfile, sin construir nada | El PR cambia la imagen base y la nueva tiene más vulnerabilidades críticas o altas que la anterior |
| Image layers scan (Trivy) | La imagen construida, separando la imagen base de los layers que agrega el Dockerfile | Alguno de los dos grupos tiene más críticas o altas que en la rama base |

En ambos jobs un Dockerfile nuevo se compara contra cero. El job de Trivy cuenta CVE únicos, no paquetes: un CVE que afecta a varios paquetes cuenta una sola vez. El job de Trivy solo construye cuando el PR cambia archivos del contexto de build, que es la carpeta del Dockerfile. Si la imagen no se puede construir, el job avisa y no bloquea.

Un tercer job, `PR comment`, deja en el PR un único comentario con el resultado de ambos escaneos y la lista de vulnerabilidades que el PR introduce; se actualiza en cada ejecución. El resumen de cada job trae la lista completa.

Las dependencias y el código los cubren los checks nativos de Snyk (`security/snyk` y `code/snyk`).

## Configuración en la organización

| Tipo | Nombre | Valor |
| --- | --- | --- |
| Secret de Actions | `SNYK_TOKEN` | Token de Snyk |
| Variable de Actions | `SNYK_API` | URL de la API de Snyk, por ejemplo `https://api.us.snyk.io` |
| Variable de Actions | `SNYK_ORG` | Slug de la organización en Snyk |

## Límites conocidos

- El contexto de build siempre es la carpeta del Dockerfile, sin argumentos ni secrets de build.
- Las imágenes base deben poder descargarse sin credenciales desde el runner.
- Trivy aproxima lo que mostrará Amazon Inspector, pero las listas no son idénticas.
- Los PRs desde forks no reciben el secret, así que fallan si cambian la imagen base.

## Pruebas

```sh
python3 -m unittest discover tests
```
