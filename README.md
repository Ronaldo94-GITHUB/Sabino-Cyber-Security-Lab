# Sabino Cyber Security Lab — Ethical Hacking

![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white)
![Cybersecurity](https://img.shields.io/badge/Cybersecurity-Educational-blue)
![Automated Tests](https://img.shields.io/badge/Automated%20Tests-110%20Passed-brightgreen)
![Browser Checks](https://img.shields.io/badge/Browser%20Checks-12%20Passed-brightgreen)
![Version](https://img.shields.io/badge/Version-1.0.0-blue)

[Português](docs/README-PT-BR.md) |
[English](docs/README-EN.md)

## Sobre o projeto

Plataforma educacional de cibersegurança desenvolvida
em Python para demonstrar controles defensivos,
segurança de autenticação, avaliação de riscos
e integridade de evidências digitais.

O sistema utiliza dados sintéticos e funciona
localmente, sem dependências externas de execução.

## Funcionalidades

- Auditoria heurística de senhas.
- Simulação de autenticação.
- Hash PBKDF2-HMAC-SHA256 com salt.
- Bloqueio temporário de autenticação.
- Registro de eventos de segurança.
- Classificação de riscos.
- Recomendações de mitigação.
- Relatórios HTML.
- Dashboard interativo bilíngue.
- Exportação CSV e JSON.
- Validação de integridade SHA256.
- Proteção contra Path Traversal.
- Rejeição de links simbólicos.
- Validação de manifestos.
- Execução integrada com hardening obrigatório.

## Arquitetura

```mermaid
flowchart TD
    A[Secure Platform Executor] --> B[Platform Orchestrator]
    B --> C[Password Audit]
    B --> D[Authentication Simulator]
    B --> E[Security Risk Engine]
    E --> F[HTML Security Report]
    E --> G[Security Dashboard]
    F --> H[Evidence Manifest]
    G --> H
    H --> I[Security Hardening]
    I --> J{Validation}
    J -->|PASS| K[Secure Acceptance]
    J -->|FAIL| L[Reject Acceptance]
```

## Tecnologias

| Tecnologia | Aplicação |
|---|---|
| Python | Núcleo da plataforma |
| HTML | Relatórios e dashboard |
| CSS | Interface visual |
| JavaScript | Interatividade |
| JSON | Manifestos e evidências |
| CSV | Exportação de resultados |
| SHA256 | Integridade de arquivos |
| unittest | Testes automatizados |
| PowerShell | Automação local |
| Git | Controle de versão |

## Executando o projeto

Na raiz do repositório:

```powershell
python -m src.secure_platform
```

Os relatórios serão gerados em:

    reports/secure-runs/

## Testes automatizados

```powershell
python -m unittest discover -s tests -v
```

## Homologação técnica local

| Categoria | Resultado |
|---|---|
| Testes automatizados | 110/110 |
| Testes manuais do navegador | 12/12 |
| Documentação original | 8/8 |
| Security Hardening | PASS |
| Symbolic Link Runtime | PASS |
| Evidence Integrity | PASS |

## Cenários demonstrativos

| Cenário | Risco | Pontuação |
|---|---|---|
| Protected Scenario | LOW | 0/100 |
| Missing MFA | MEDIUM | 25/100 |
| Weak Authentication | HIGH | 55/100 |
| Critical Scenario | CRITICAL | 100/100 |

## Documentação

- [Arquitetura](docs/architecture/platform-architecture.md)
- [Controles de segurança](docs/security/security-controls.md)
- [Política de uso ético](docs/security/ethical-use.md)
- [Guia de validação](docs/validation-guide.md)
- [Roadmap](docs/release-roadmap.md)
- [Release Notes](docs/release-notes-v1.0.md)
- [Changelog](CHANGELOG.md)

## Limitações

A avaliação de riscos é heurística e educacional.

O simulador não constitui um serviço de autenticação
pronto para produção.

A plataforma não implementa MFA real.

SHA256 não substitui assinatura digital.

Os testes locais não constituem certificação
independente de segurança.

O laboratório prático Kali Linux, Metasploitable 2
e SMB permanece pendente.

## Uso ético

Utilize exclusivamente dados sintéticos e ambientes
próprios ou expressamente autorizados.

## Status da versão

Versão educacional **1.0.0 publicada**. Consulte a [release oficial](https://github.com/Ronaldo94-GITHUB/Sabino-Cyber-Security-Lab/releases/tag/v1.0.0). O laboratório prático permanece pendente.


## Demonstração

Após clonar ou extrair o repositório, abra:

- [Dashboard HTML](demo/security-dashboard.html)
- [Relatório HTML](demo/security-assessment.html)
- [Dados CSV](demo/security-dashboard.csv)
- [Dados JSON](demo/security-dashboard.json)

Os arquivos HTML funcionam localmente no navegador.

Os dados são exclusivamente sintéticos.

## Evidências de validação

- [Resumo técnico](evidence/validation-summary.json)
- [Manifesto SHA256 da release v1.0.0](https://github.com/Ronaldo94-GITHUB/Sabino-Cyber-Security-Lab/blob/v1.0.0/SHA256SUMS.txt) — referente ao pacote original, não às alterações posteriores de documentação.

## Autor

Ronaldo Augusto Sabino

## Licença

Distribuído sob a [licença MIT](LICENSE).

Copyright (c) 2026 Ronaldo Augusto Sabino.

## Status do desafio DIO

A plataforma educacional foi homologada localmente.

O laboratório prático SMB com Kali Linux e
Metasploitable 2 permanece pendente.

Este projeto não declara a conclusão integral
do desafio prático da DIO.


## Resultados da demonstração

| Indicador | Resultado |
|---|---:|
| Cenários sintéticos | 4 |
| Achados de segurança | 8 |
| Risco médio heurístico | 45/100 |

### Evidência visual dos resultados

O gráfico abaixo representa os dados demonstrativos publicados, não uma captura de um ataque real.

```mermaid
pie showData
    title Distribuição dos quatro cenários sintéticos
    "Baixo" : 1
    "Médio" : 1
    "Alto" : 1
    "Crítico" : 1
```

### Galeria de evidências

| Evidência | Artefato disponível | Captura de tela |
|---|---|---|
| Dashboard interativo | [HTML](demo/security-dashboard.html) | A adicionar |
| Relatório de segurança | [HTML](demo/security-assessment.html) | A adicionar |
| Exportação de dados | [CSV](demo/security-dashboard.csv) / [JSON](demo/security-dashboard.json) | A adicionar |
| Homologação local | [Resumo JSON](evidence/validation-summary.json) | A adicionar |
| Laboratório Kali/SMB | [Status](docs/security/practical-lab-status.md) | Pendente |

As capturas reais serão adicionadas após revisão de privacidade, sem credenciais, tokens ou informações pessoais. Os HTML podem ser baixados e abertos no navegador; o GitHub não executa a interface interativa diretamente na visualização do código.

## Instalação e reprodução

Requisitos: Python 3 e Git. Não são necessários serviços pagos nem bibliotecas externas para a execução educacional.

```powershell
git clone https://github.com/Ronaldo94-GITHUB/Sabino-Cyber-Security-Lab.git
cd Sabino-Cyber-Security-Lab
python -m src.secure_platform
python scripts/run_secure_regression.py
```

## Estrutura do repositório

```text
src/       # Módulos Python e execução segura
tests/     # Testes unitários e integrados
scripts/   # Automação de regressão
demo/      # Relatórios e dados sintéticos
evidence/  # Resumo de homologação
docs/      # Arquitetura, segurança e roadmap
```

## Controles defensivos demonstrados

| Controle | Implementação educacional |
|---|---|
| Armazenamento de senha | PBKDF2-HMAC-SHA256 com salt aleatório |
| Tentativas inválidas | Bloqueio temporário simulado |
| Auditoria | Eventos em memória |
| Avaliação de risco | Pontuação heurística, não CVSS |
| Integridade | SHA-256 e validação de manifesto |
| Arquivos | Validação de caminhos e rejeição de links simbólicos |
| Aceitação | Emissão de evidência somente após validação |

## Roadmap de evolução

| Versão / etapa | Escopo | Status |
|---|---|---|
| 1.0.0 | Plataforma educacional, dashboard, hardening e testes | Publicada |
| 5A | Diagnóstico de infraestrutura | Concluído localmente |
| 5B–5C | Avaliar Live USB e arquitetura isolada | Planejado |
| 6–8 | Laboratório autorizado Kali Linux / Metasploitable 2, validação e evidências | Pendente |
| 9 | Entrega do desafio DIO | Pendente |
| 1.1 (proposta) | Análise de logs, monitoramento e detecção defensiva | Planejado |
| 1.2 (proposta) | Simulação de resposta a incidentes e gestão de evidências | Planejado |
| 2.0 (proposta) | Avaliar API, persistência, dashboard ampliado e integração de controles | Futuro |

A retomada do laboratório depende de recursos suficientes e isolamento validado. As versões futuras são propostas, não funcionalidades entregues.

## Competências demonstradas

Engenharia de software, Python, segurança defensiva, autenticação, avaliação de riscos, testes automatizados, hardening, documentação técnica, integridade de artefatos e gestão de releases.

## Contribuições

Sugestões podem ser registradas em Issues. Alterações devem preservar o uso ético, utilizar dados sintéticos, incluir testes e documentar limitações. Não envie credenciais reais ou dados sensíveis.
