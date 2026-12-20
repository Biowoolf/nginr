# Закреплённый nFPM для GitLab runner

`nfpm_2.49.2_Linux_x86_64.tar.gz` — официальный архив релиза
[nFPM v2.49.2](https://github.com/goreleaser/nfpm/releases/tag/v2.49.2).

SHA-256: `494554fc9105c0bcea5c5e8e6cb9b4ac155ff5b22f27501c9e9e8d8803ca1c15`

Задания `release:deb` и `release:rpm` сначала качают nFPM с GitHub через
`scripts/ci-fetch-nfpm.sh` и сверяют хеш до распаковки. Если в GitLab задана
маскированная переменная `github_token`, скрипт передаёт её GitHub и не
печатает. Этот архив — запасной путь, если загрузка с GitHub не удалась.
