# Registro do ARTEX como produto no guardIAn

## Onde está o guardIAn hoje

Busca feita em 15/12/2026 no GitHub do Lucas (52 repositórios) e em `/workspace` do box:

- **Não existe repositório de aplicação do guardIAn** (nenhum app/web/backend com cadastro de produtos). O único
  repositório "guard" relacionado é este fork (`guardian-artex`); `grapho-guard` e `NaluCyberSecurity` não são o guardIAn.
- O guardIAn é um **kit distribuído como ZIP** (versão 1.2.1, `kit-guardian-1.2.1.zip`) vendido na Kiwify, com área de
  membros. Conteúdo: `Abrir-guardIAn.html` (ficha offline que aceita o termo e calcula a nota), skill
  `.claude/skills/auditoria-site` (Grok Bot / Claude Code), `termo/Termo-de-Autorizacao-guardIAn.pdf|docx`,
  `grok-bot/instrucoes-do-bot.txt`, guias e cofre Obsidian. Cópia local: `/workspace/guardian-tutoriais/kit-1.2.1/`.
- A fórmula da nota e o modelo de relatório que a ponte reproduz estão em
  `auditoria-site/referencias/02-gravidade.md` e `03-modelo-relatorio.md` (e `modelos/relatorio.html`).

Consequência: "cadastrar o produto" não é um INSERT num sistema; é **uma nova oferta + uma nova skill/fluxo** no ecossistema
do kit. Abaixo, onde cada peça entra.

## Conflito a resolver antes de vender

O kit 1.2.1 é explicitamente **passivo**: a skill proíbe testes ativos ("Nunca sugira tentar senha em painel, enviar
POST para webhook, ... varrer portas e subdomínios"), e o termo atual autoriza revisão passiva. O ARTEX faz **teste
ativo** (com sandbox e allow-list, mas ativo). Portanto:

1. O ARTEX **não** deve ser ligado à skill `auditoria-site` do comprador do kit. Deve ser um **serviço operado pela NALU**
   (Lucas) na VPS dele, vendido como upsell/produto à parte (ex.: "guardIAn Pro — teste de intrusão autorizado").
2. Precisa de um **termo de autorização próprio para teste ativo** (o atual não cobre e já está marcado como sujeito a
   revisão jurídica). Esse termo novo é o que alimenta o `guardian-termo-artex/1` da ponte.

## Pontos de integração concretos

| # | Peça | Onde entra | Estado |
|---|---|---|---|
| 1 | Termo de teste ativo (PDF/DOCX) | `termo/` do kit Pro, com os campos do `guardian-termo-artex/1`: escopo (hosts/IPs), fora do escopo, janela ≤ 31 dias, sem DoS, sem alterar dados, aceite de subdomínios, contas de teste | **pendente** (texto jurídico) |
| 2 | Coleta do termo → JSON | Formulário (Kiwify pós-compra / página de onboarding / ficha HTML nova) que gera o `termo.json` + hash SHA-256 do PDF assinado + prova DNS TXT verificada | **pendente** (escolher a ferramenta) |
| 3 | Motor + ponte | Este fork: `cmd/artex-guardian` na VPS (runbook) | **pronto no código**, falta subir |
| 4 | Agente guardIAn Pro (Grok Bot) | Skill nova `auditoria-artex` (irmã da `auditoria-site`): recebe o `pacote.json`, redige o relatório final em PT-BR no visual guardIAn (preto/off-white/vermelho `#D9381B`), HTML/PDF via `modelos/relatorio.html`, com escopo, itens não avaliados e aviso de que a nota não é certificação | **pendente** (skill a escrever; formato de entrada definido) |
| 5 | Reverificação | Após o cliente corrigir: `POST /api/exploration/findings/{id}/retests` (ou tool MCP `artex_start_finding_retest`) e novo `coletar` | rota existe; comando `retestar` na ponte é próximo passo |
| 6 | Oferta | Kiwify: produto/upsell novo, página de vendas e área de membros com link "Código-fonte ARTEX (AGPL)" para este repositório | **pendente** (decisão comercial) |

### Contrato de entrada do agente (item 4)

O agente consome só o JSON `guardian-artex-pacote/1` (exemplo completo em `../exemplos/pacote.exemplo.json`):

- montar "Identificação e escopo" com `identificacao`;
- "Resumo em 3 linhas" com `resumo`;
- "Nota geral" com `nota.valor` + `nota.faixa` + `nota.observacao`;
- "Problemas encontrados" agrupando `achados[]` com `conta_na_nota=true` por `gravidade`, usando `onde`,
  `evidencia_minima`, `impacto`, `como_corrigir` (traduzir para PT-BR simples quando vier em inglês) e `prompt_para_ia`;
- seção "Hipóteses (não entram na nota)" com `hipoteses[]`;
- tratar `avisos[]` antes de entregar (ex.: ativo fora do termo → revisar com o Lucas, não publicar);
- nunca colar `relatorio_tecnico_md` cru no material do cliente.

## Decisões que só o Lucas toma

1. Produto separado ou upsell do guardIAn (e preço; sugere-se separado, por ser serviço operado e não kit).
2. Quem opera: só a NALU (recomendado) ou o cliente também cria tarefas (muda risco, auth e termo).
3. Texto do termo de teste ativo (revisão jurídica).
4. LLM e teto de custo por auditoria (impacta preço).
5. Se a reverificação automática entra no pacote ou é cobrada à parte.
