# NotFound404 · Protótipo de Segurança para Smart Glasses com IA

Protótipo web interativo da equipe **NotFound404** para o **GrandPrix de Inovação 2026**, no desafio de **Cibersegurança e Ética Digital** proposto pela Petrobras.

**Protótipo no ar:** [gp-notfound404.web.app](https://gp-notfound404.web.app/)

## A proposta

Um operador em campo usa óculos inteligentes (Smart Glasses) que enviam dados para uma IA corporativa. O protótipo mostra como esses dados podem ser protegidos em cada etapa do caminho e como o acesso pode ser revogado quando houver uso indevido.

## O que a simulação mostra

1. **IAM e ponto digital:** identidade, MFA e token temporário do operador.
2. **Smart Glasses:** captura local com sessão autenticada.
3. **Edge Gateway:** validação do dispositivo e filtragem inicial.
4. **TLS 1.3:** criptografia do dado em trânsito.
5. **IA corporativa:** processamento com escopo mínimo e políticas de acesso.
6. **Banco com AES-256:** criptografia do dado em repouso.
7. **Resposta ao operador:** com DLP verificando perda de dados e SIEM registrando os eventos.

Durante a simulação aparecem incidentes, como interceptação no caminho, token indevido, dispositivo inseguro, perda de dados e banco sem proteção. Quem apresenta escolhe a ação de segurança certa para cada um, e o painel mostra estatísticas e logs em tempo real.

## Tecnologias

HTML, CSS e JavaScript puro, com hospedagem no Firebase Hosting.

## Como rodar

Abra o `index.html` no navegador, ou acesse a versão publicada.

---

Equipe NotFound404 · GrandPrix de Inovação 2026 · repositório de [Arthur Henrique Kochan](https://github.com/KrathK9722)
