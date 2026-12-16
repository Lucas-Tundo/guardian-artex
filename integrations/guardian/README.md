# Ponte ARTEX → guardIAn (agente tradutor)

Camada de integração entre o **termo de autorização do guardIAn** e o motor **ARTEX** deste fork
(<https://github.com/Lucas-Tundo/guardian-artex>, AGPL-3.0). Ela **não altera a lógica de varredura do ARTEX**:
só consome a API HTTP dele e transforma o resultado no pacote que o guardIAn usa para gerar nota e plano de ação.

~~~
termo guardIAn (JSON) ──validar──▶ company + scope no ARTEX ──▶ POST /api/tasks (company_ids, target_gate=on, turbo=off)
                                                              │
                         conferência pós-criação: company_ids, target_gate, turbo, GET /api/tasks/{id}/egress ⊆ termo
                                                              │ (se falhar → POST /api/tasks/{id}/control pause)
                                                              ▼
findings (GET /api/exploration/findings?task=) + detalhe (GET /api/exploration/findings/{id}) + GET /api/report?task=
                                                              │
                                                              ▼
                                   pacote guardian-artex-pacote/1 (nota 0–100, achados, hipóteses, prompts)
~~~

## Peças

| Caminho | O que faz |
|---|---|
| `integrations/guardian/artex` | Cliente HTTP mínimo (stdlib): login, companies/scope, tasks, control, egress, findings, report. Não segue redirect (não vaza o Bearer), limita corpo a 16 MiB. |
| `integrations/guardian/termo` | Modelo do termo (`guardian-termo-artex/1`), validação rígida e conversão para regras de escopo do ARTEX. |
| `integrations/guardian/traduzir` | Achados ARTEX → pacote guardIAn: severidade 1:1, nota pela fórmula do kit (`02-gravidade.md`), deduplicação por causa raiz, redação de segredos, "como corrigir" e "prompt para a IA". |
| `cmd/artex-guardian` | CLI que amarra tudo: `validar`, `iniciar`, `status`, `coletar`. |
| `integrations/guardian/exemplos/` | `termo.exemplo.json` (fictício) e `pacote.exemplo.json` (saída real do tradutor sobre achados fictícios). |
| `integrations/guardian/docs/RUNBOOK-VPS.md` | Subir o ARTEX na VPS (Docker Compose + Postgres + LLM, sandbox required, loopback). |
| `integrations/guardian/docs/REGISTRO-PRODUTO-GUARDIAN.md` | Onde a ponte encaixa no produto guardIAn e o que falta. |

## Como o escopo autorizado é amarrado (e por quê)

O MCP do ARTEX (`cmd/artex-mcp-server`, tool `artex_create_task`) só envia `name, description, goal, task_mode,
coverage_profile`. **Não manda `company_ids` nem regras de escopo**, então uma tarefa criada pelo MCP roda sem o
allow-list do cliente. Por isso a ponte usa a **API HTTP** — e não precisou mudar nenhum endpoint do ARTEX:

1. **Termo validado antes de tudo** (`termo.Validate`). Se falhar, nenhuma chamada ao ARTEX é feita. Exige:
   janela aberta agora e ≤ 31 dias; assinatura + SHA-256 do PDF assinado; `fora_do_escopo` preenchido;
   `sem_negacao_de_servico` e `sem_alteracao_de_dados` = true; hosts "nus" (sem curinga, esquema, porta ou caminho);
   IP/CIDR público, CIDR no máximo /24 (IPv4) ou /64 (IPv6); **prova de controle verificada** para o domínio
   registrável (eTLD+1) de cada host e para cada IP/CIDR; máx. 50 regras. Campos desconhecidos no JSON são recusados.
2. **Uma company por termo** (`guardIAn | <cliente> | <termo_id>`) criada com `POST /api/companies` já com o escopo.
   A API de operador grava essas regras como aprovadas, e são elas que alimentam o egress da tarefa. Se a company já
   existe (re-execução do mesmo termo), o escopo é **substituído** (`reset=true`) para ficar idêntico ao termo.
3. **Tarefa amarrada**: `POST /api/tasks` com `company_ids=[id]`, `target_gate=true` (gate de aprovação de alvos),
   `turbo=false` (sem auto-aprovação), `timeout_seconds` limitado ao fim da janela, e descrição/objetivo espelhando o
   termo (inclui o SHA-256 do arquivo do termo para rastreabilidade).
4. **Conferência pós-criação**: relê a tarefa (company_ids, target_gate, turbo) e o `GET /api/tasks/{id}/egress`
   (`sandbox_mode=required`, sem `scope_error`, todo domínio/CIDR liberado coberto pelo termo). Qualquer divergência
   → a tarefa é **pausada** e o comando falha.
5. **Coleta só do termo certo**: `coletar` recusa uma tarefa cuja descrição não contém o SHA-256 do termo informado.
   Achados cujos ativos caem fora do termo geram aviso para revisão manual antes da entrega.

Semântica importante: o ARTEX trata uma regra de domínio como **host + subdomínios**
(`sandbox/policy.go`: `h == regra || HasSuffix(h, "."+regra)`). Por isso o termo precisa declarar
`"aceita_subdominios": true` e a prova de controle é do domínio registrável.

Alternativa descartada por ora: estender `artex_create_task` no MCP para aceitar `company_ids`. Funciona, mas cria
divergência com o upstream em `cmd/artex-mcp-server` e ainda exigiria criar a company por fora. A API HTTP já cobre
tudo sem patch no núcleo. Se um dia o agente guardIAn precisar só de MCP, o patch é pequeno e deve ir para este fork público.

## Uso

~~~bash
go build -o artex-guardian ./cmd/artex-guardian

export ARTEX_URL=http://127.0.0.1:8787      # via túnel SSH para a VPS
export ARTEX_PASSWORD='senha do console'     # ou ARTEX_TOKEN=<Bearer da sessão>; usuário padrão "ARTEX"

./artex-guardian validar -termo termo.json                # só valida, não chama o ARTEX
./artex-guardian iniciar -termo termo.json -dry-run       # mostra company/scope/tarefa que seriam enviados
./artex-guardian iniciar -termo termo.json -timeout 4h    # cria company+scope+tarefa e confere egress
./artex-guardian status  -task 42 -termo termo.json       # status + reconfere egress (pausa se sair do termo)
./artex-guardian coletar -task 42 -termo termo.json -out pacote.json
~~~

Flags de `coletar`: `-aceitar-nao-verificados` conta na nota achados `confirmed` sem `verification_status=verified`
(padrão: não contam, viram hipótese); `-sem-relatorio` omite o relatório Markdown técnico do pacote.

## Pacote de saída (`guardian-artex-pacote/1`)

Veja `exemplos/pacote.exemplo.json`. Campos principais:

- `identificacao`: projeto, data, escopo autorizado, itens não avaliados (fora do escopo do termo), método.
- `resumo`: as 3 linhas do modelo de relatório do kit.
- `nota`: `valor` 0–100, `faixa`, `desconto_bruto`, `teto` (39 com crítico, 69 com alto) e o aviso de que não é certificação.
- `achados[]`: `titulo, gravidade (critica|alta|media|baixa), onde[], evidencia_minima (redigida), impacto,
  como_corrigir[], prompt_para_ia, confianca{nivel_prova, verificacao, ...}, conta_na_nota, causa_raiz`.
- `hipoteses[]`: achados não confirmados/não verificados, rebaixados para `informativa` (não entram na nota).
- `encerrados`: contagem de `false_positive`, `duplicate`, `fixed` etc.
- `avisos[]`: resultado parcial, ativos fora do termo.
- `relatorio_tecnico_md`: relatório técnico do ARTEX, redigido. **Uso interno do agente — nunca entregar cru ao cliente.**

Regras de tradução:

- Severidade ARTEX → guardIAn 1:1 (`critical→critica` …). `informativa` só para hipóteses.
- Conta na nota apenas `status=confirmed` **e** `verification_status=verified` (configurável).
- Mesma causa raiz (`vulnclass@host`) conta uma vez: fica a mais grave, as demais aparecem com `conta_na_nota=false`.
- "Como corrigir": extraído da seção de remediação do relatório do achado no ARTEX (geralmente em inglês — o agente
  guardIAn traduz ao redigir); se não houver, usa orientação defensiva por classe. Sempre termina com o passo de reteste.
- Redação: cabeçalhos Authorization/Cookie, Bearer/Basic, JWT, `password=/token=/api_key=`, chaves `sk-/AKIA/ghp_/xox`,
  hex ≥ 40 e valores opacos ≥ 48 caracteres viram `[OCULTO]`.

O pacote é **insumo** para o agente guardIAn, que redige o relatório final para o cliente (HTML/PDF no visual do
produto, nunca Markdown cru), com escopo autorizado, itens não avaliados e o aviso de que a nota não é certificação.

## Testes

~~~bash
go test -race ./integrations/... ./cmd/artex-guardian
~~~

Incluem um ARTEX falso (`httptest`) que valida o payload enviado (scope, company_ids, target_gate, turbo), a pausa
quando o egress sai do termo, a recusa de termo inválido sem nenhuma chamada de rede e a recusa de coletar tarefa de outro termo.

## Licença

AGPL-3.0, como o restante do fork. Ao oferecer o ARTEX modificado como serviço, o fonte (incluindo esta pasta)
precisa estar disponível aos usuários — o repositório público acima cumpre isso; inclua o link na área de membros.
