# Portal guardIAn

Site em que quem comprou o guardIAn (NALU Consultoria) pede uma verificação do próprio site ou uma leitura do próprio código. A interface fala só "guardIAn". Por baixo, o pedido vira o termo `guardian-termo-artex/1` e segue pela ponte que já existe em `integrations/guardian` e `cmd/artex-guardian`.

Como subir na VPS, ao lado do motor e sem expô-lo: [DEPLOY.md](DEPLOY.md).

```bash
go test ./portal/...
```
