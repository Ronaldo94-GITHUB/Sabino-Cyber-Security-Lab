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

Versão educacional 1.0.0 — candidata local.

A publicação está sujeita
à revisão final de privacidade.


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
- [Manifesto SHA256](SHA256SUMS.txt)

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
