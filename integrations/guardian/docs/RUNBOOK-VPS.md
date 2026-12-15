# Runbook: ARTEX (guardian-artex) na VPS do Lucas

Objetivo: subir o motor ARTEX deste fork numa VPS própria, **sem expor o painel na internet**, com sandbox obrigatório,
Postgres e uma chave de LLM, pronto para a ponte `artex-guardian`. Baseado em `INSTALL.md`, `.env.example` e
`docker-compose.yml` deste repositório.

> Status: **não executado**. Faltam o acesso à VPS e a chave de LLM (lista no fim). Nada foi publicado.

## 0. Regras que não mudam

- Só auditar sistemas com termo assinado e validado pela ponte (`artex-guardian validar`). Nunca criar tarefa pelo
  painel ou pelo MCP para cliente: o painel/MCP não amarra o escopo do termo.
- `ARTEX_SANDBOX=required` (padrão do compose), `ARTEX_BIND_ADDR=127.0.0.1`, `turbo` sempre desligado em cliente.
- Painel acessível só por túnel SSH. Porta 8788 (proxy de gravação) já é publicada só em 127.0.0.1 pelo compose.

## 1. Requisitos da VPS

| Item | Mínimo sugerido | Observação |
|---|---|---|
| SO | Ubuntu 24.04 LTS (ou Debian 12) x86_64 | o que vier na VPS, desde que rode Docker Engine |
| CPU / RAM | 4 vCPU / 8 GB | cada tarefa sobe um worker isolado + proxy de egress; 2 vCPU/4 GB só para teste |
| Disco | 60 GB livres | imagens `artex`, `artex-runner`, `artex-worker`, `artex-egress-proxy` + Postgres + evidências |
| Software | Docker Engine + plugin Compose v2 + plugin buildx | sem buildx o build para em `failed to parse platform` |
| Rede | saída HTTPS liberada (LLM + alvos autorizados); entrada só SSH | |

(Sizing é recomendação; ajustar depois de ver o consumo real da primeira tarefa.)

## 2. Preparar o servidor (como usuário com sudo)

~~~bash
# atualizações e firewall: só SSH entrando
sudo apt update && sudo apt -y upgrade
sudo apt -y install ufw git openssl
sudo ufw default deny incoming && sudo ufw default allow outgoing
sudo ufw allow OpenSSH && sudo ufw --force enable

# Docker oficial (inclui compose e buildx)
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker "$USER"   # sair e entrar de novo na sessão SSH
docker version && docker compose version && docker buildx version
~~~

Atenção: o Docker publica portas por fora do UFW. Por isso o bind em `127.0.0.1` (passo 3) é obrigatório, não opcional.

## 3. Clonar o fork e configurar o .env

~~~bash
sudo mkdir -p /opt/guardian-artex && sudo chown "$USER" /opt/guardian-artex
git clone https://github.com/Lucas-Tundo/guardian-artex.git /opt/guardian-artex
cd /opt/guardian-artex
git checkout v0.7.2            # ou a branch/tag aprovada; registrar qual foi
cp .env.example .env
chmod 600 .env
~~~

Editar `.env` (valores entre <> vêm do Lucas ou são gerados na hora):

~~~ini
ARTEX_BIND_ADDR=127.0.0.1
ARTEX_TRUSTED_PROXIES=
POSTGRES_USER=artex
POSTGRES_PASSWORD=<gerar: openssl rand -base64 32 | tr -d '/+=' >
POSTGRES_DB=artex
ARTEX_RUNNER_TOKEN=<gerar: openssl rand -hex 32>
ARTEX_SECRET_KEY=<gerar: openssl rand -base64 32>   # guardar no cofre; perder = perder segredos do banco
ARTEX_SANDBOX=required
# LLM: preencher UMA das opções
ANTHROPIC_API_KEY=<chave do Lucas>
OPENAI_API_KEY=
ARTEX_LLM_PROVIDER=
ARTEX_LLM_MODEL=
~~~

O compose recusa subir com `ARTEX_RUNNER_TOKEN` vazio. Escreva `$$` para um `$` literal no `.env`.

## 4. Build e subida

~~~bash
cd /opt/guardian-artex
export ARTEX_VERSION=$(git describe --tags --always) ARTEX_REVISION=$(git rev-parse HEAD)
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy   # imagens de sandbox por tarefa
docker compose up -d
docker compose ps                       # postgres, artex, artex-runner = running (não restarting)
docker compose port artex 8787          # deve mostrar 127.0.0.1:8787
curl -s http://127.0.0.1:8787/api/health   # {"ok":true}
docker compose logs artex | grep "Setup token"   # NÃO compartilhar
~~~

Se o build parar em `agent isolation self-test failed`, ver a seção de troubleshooting do `INSTALL.md` (não desligar o sandbox).

## 5. Primeiro acesso (claim do painel) por túnel

No computador do Lucas:

~~~bash
ssh -N -L 8787:127.0.0.1:8787 <usuario>@<ip-da-vps>
# abrir http://localhost:8787 → /setup → colar o Setup token → definir a senha do console (usuário "ARTEX")
~~~

No painel: **System → LLM** confirmar o perfil; definir **orçamento de tokens/turnos** por tarefa (teto de custo por
auditoria a combinar com o Lucas); manter turbo desligado.

## 6. Instalar e testar a ponte

Rodar a ponte **na própria VPS** (fala com `127.0.0.1:8787` sem expor nada):

~~~bash
# Go >= 1.26 na VPS, ou compilar no box e copiar o binário (GOOS=linux GOARCH=amd64)
cd /opt/guardian-artex && go build -o /usr/local/bin/artex-guardian ./cmd/artex-guardian
export ARTEX_URL=http://127.0.0.1:8787 ARTEX_PASSWORD='<senha do console>'
artex-guardian validar -termo integrations/guardian/exemplos/termo.exemplo.json   # falha fora da janela do exemplo: esperado
~~~

Prova de integração (laboratório, **sem cliente real**): criar um termo de teste para um alvo de laboratório do
próprio Lucas (ex.: um subdomínio dele com app vulnerável de treino, como OWASP Juice Shop, rodando em outra VPS/
container dele), com prova DNS TXT verificada, e então:

~~~bash
artex-guardian iniciar -termo lab.json -dry-run
artex-guardian iniciar -termo lab.json -timeout 2h
artex-guardian status  -task <id> -termo lab.json
artex-guardian coletar -task <id> -termo lab.json -out pacote-lab.json
~~~

Critérios de aceite: egress da tarefa = só os hosts do termo; `target_gate=true`, `turbo=false`; pacote gerado com
nota e achados; nenhum segredo no pacote.

## 7. Como o agente guardIAn chama a ponte

Opção recomendada: o agente (Grok Bot) executa a ponte via SSH na VPS, com chave SSH dedicada e restrita
(`command=` no `authorized_keys` limitado a `/usr/local/bin/artex-guardian`), e lê o `pacote.json` de volta.
O token do ARTEX nunca sai da VPS. Alternativa: túnel SSH a partir do ambiente do agente e `ARTEX_URL=http://127.0.0.1:8787`.

Não usar domínio público para o painel neste momento. Se um dia for necessário (ex.: o cliente acompanhar), usar
reverse proxy com TLS + autenticação extra, `ARTEX_TRUSTED_PROXIES` apontando para o proxy e firewall restrito.

## 8. Operação

- Atualizar: `git pull` (ou checkout da nova tag) → repetir os dois `build` do passo 4 → `docker compose up -d`.
- Backup: `scripts/backup.sh` (Postgres + data/keys). Guardar `.env` e `keys/` fora da VPS, cifrados.
- Logs: `docker compose logs --tail=200 artex`; auditoria de egress por tarefa em `GET /api/tasks/{id}/egress`.
- AGPL: manter o fork público com qualquer patch aplicado na VPS (nada de mudanças só locais).

## 9. O que precisa vir do Lucas

1. **Acesso SSH à VPS**: IP/hostname, usuário com sudo e uma chave SSH (ou ele roda os comandos dos passos 2–4
   seguindo este runbook). Informar SO, vCPU/RAM/disco do plano.
2. **Chave de LLM** (Anthropic ou OpenAI-compatível) + modelo desejado + **teto de custo por auditoria**.
3. **Senha do console ARTEX**: ele define no `/setup` (passo 5) e guarda no cofre; o agente recebe via variável de ambiente.
4. **Domínio**: não é necessário para subir (painel só por túnel). Necessário apenas para o **alvo de laboratório**
   da prova de integração (um subdomínio dele com prova DNS TXT) — e, opcionalmente no futuro, para painel com TLS.
5. **Alvo de laboratório autorizado** para o teste ponta a ponta (sistema dele mesmo, sem dados reais).
6. Aprovação de qual tag/branch do fork vai para a VPS (sugestão: `v0.7.2` + a branch `guardian-integration` mesclada).
