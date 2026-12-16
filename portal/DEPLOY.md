# Subir o portal guardIAn na VPS

O portal fica **no mesmo servidor** do motor, como mais um serviço do Compose. Quem compra o guardIAn abre este site (ou um iframe na área de membros da Kiwify). O motor continua só em `127.0.0.1:8787` e na rede interna do Compose. Este arquivo não publica nada: quem executa é o Lucas, na VPS.

## O que entra na rede

| Peça | Onde escuta | Quem alcança |
|---|---|---|
| Motor | `127.0.0.1:8787` no host, e `artex:8787` na rede do Compose | só o portal e o túnel SSH |
| Portal | `127.0.0.1:8790` no host | o nginx do subdomínio |
| Nginx | 443 no subdomínio | os compradores |

Não crie `ports:` para `8787` apontando para `0.0.0.0`. Não coloque o portal na rede `egress-net`.

## 1. Arquivo de ambiente

No diretório do fork (o mesmo do `docker-compose.yml` do motor), com o projeto Compose já de pé:

```bash
cp portal/deploy/portal.env.example .env.portal
chmod 600 .env.portal
```

Preencha `.env.portal`. Em produção o processo recusa subir se `GUARDIAN_MOCK`, `GUARDIAN_DEV_MAILBOX` ou `GUARDIAN_DEV_SKIP_VERIFY` estiverem em `1`.

`ARTEX_PASSWORD` é a senha do console do motor (a mesma do `/setup`). `GUARDIAN_SECRET`, `GUARDIAN_ADMIN_TOKEN` e `KIWIFY_WEBHOOK_TOKEN` saem de `openssl rand -hex 32`.

`GUARDIAN_PUBLIC_URL` é o endereço https do subdomínio, sem barra no fim. Ele entra no texto do e-mail só como referência; o código em si vai no corpo.

`SMTP_FROM` pode ser `guardIAn <acesso@seudominio>`. O nome aparece no cabeçalho; o endereço puro é o que vai no envelope, senão o servidor (Resend, por exemplo) recusa com `501 Bad sender address syntax`. Porta `465` abre TLS direto; `587` negocia STARTTLS. Se o envio falhar, a pessoa vê a mesma resposta de sempre e o erro fica no log, sem o código.

## 2. Subir junto do motor

O nome do projeto precisa ser o mesmo que já roda o motor, para os dois dividirem a rede e o portal achar `http://artex:8787`. Confira com `docker compose ls`. Se o diretório for `/opt/artex`, o nome padrão é `artex`.

```bash
cd /opt/artex   # ou /opt/guardian-artex, o diretório real
docker compose -p artex \
  -f docker-compose.yml \
  -f portal/deploy/docker-compose.yml \
  up -d --build guardian-portal
docker compose -p artex ps
curl -fsS http://127.0.0.1:8790/api/saude    # {"ok":true}
```

O build usa a raiz do repositório (o binário importa `integrations/guardian`) e a imagem final só leva o binário do portal, certificados e o curl do healthcheck.

Conta manual, sem esperar a Kiwify:

```bash
docker compose -p artex exec guardian-portal \
  guardian-portal admin add-user -email comprador@email.com -nome "Nome"
docker compose -p artex exec guardian-portal \
  guardian-portal admin grant -email comprador@email.com -n 1 -nota cortesia
```

`admin` roda dentro do container e usa o mesmo SQLite em `/var/lib/guardian`.

## 3. Nginx

`portal/deploy/nginx-guardian.conf` é o sítio. Ajuste o `server_name`, ative o certificado e recarregue o nginx. O `proxy_pass` é `http://127.0.0.1:8790`. Não há `proxy_pass` para a porta 8787.

Com o site em https, deixe `GUARDIAN_COOKIE_SECURE=1` e `GUARDIAN_TRUST_PROXY=1` (o portal só acredita no `X-Forwarded-For` com essa variável).

Para embutir numa aula da Kiwify, o iframe aponta para `GUARDIAN_PUBLIC_URL`. O padrão de `GUARDIAN_FRAME_ANCESTORS` já permite `https://*.kiwify.com.br` e `https://*.kiwify.com`. Se a área de membros for outro domínio, acrescente a origem exata. Cookie `SameSite=lax` funciona quando a pessoa usa o portal no próprio endereço. Se o login dentro do iframe da Kiwify perder a sessão, troque para `GUARDIAN_COOKIE_SAMESITE=none` (exige https).

## 4. Webhook da Kiwify

No produto, em webhooks / área de membros:

- URL: `https://verificar.seudominio.com.br/api/webhooks/kiwify?token=O_VALOR_DE_KIWIFY_WEBHOOK_TOKEN`
- Eventos: compra aprovada, reembolso, chargeback, cancelamento de assinatura, renovação

Pedido aprovado ou renovado cria ou reativa a conta. Reembolso, chargeback ou cancelamento desativa. Se `KIWIFY_PRODUCT_IDS` estiver preenchido, avisos de outros produtos são ignorados.

O token vai na query ou no cabeçalho `X-Guardian-Token`. Sem ele o endpoint responde 401.

## 5. Prova de domínio e cota

Antes de qualquer teste no ar a pessoa aceita o termo (nome, documento, data, IP e o hash do texto ficam gravados) e publica `guardian-verify=<código>` num TXT do domínio ou em `https://<domínio>/.well-known/guardian-verify.txt`. Sem uma das duas provas o teste não começa. O escopo fica só naquele host.

Leitura de código (texto ou zip) não fala com a rede do cliente e ainda assim gasta cota. O padrão é 1 verificação a cada 30 dias. `admin grant` soma verificações extras que não expiram com a janela.

## 6. Rodar na máquina, sem a VPS

Não aponta para site de terceiros. O motor é um dublê local:

```bash
export GUARDIAN_SECRET="$(openssl rand -hex 24)"
export GUARDIAN_MOCK=1
export GUARDIAN_BIND=127.0.0.1:8790
export GUARDIAN_DB="$PWD/portal-dev.db"
go run ./portal/cmd/guardian-portal admin add-user -email voce@email.com -nome "Seu Nome"
go run ./portal/cmd/guardian-portal serve
```

Com `GUARDIAN_MOCK=1` o correio local liga sozinho: o código de entrada aparece em `GET /api/dev/correio?email=...` e no log. A página `/demo` mostra os estados do mascote sem iniciar verificação.

Para percorrer o fluxo até o relatório sem um DNS de verdade, só neste modo local:

```bash
export GUARDIAN_DEV_SKIP_VERIFY=1
```

Isso não existe em produção: o processo recusa a combinação.

## 7. Testes

```bash
go test ./portal/...
```

Eles falam com o dublê do motor (`portal/internal/mockartex`), nunca com um alvo real.
