# Sabino Cyber Security Lab — Ethical Hacking

## Visao geral

Plataforma educacional de ciberseguranca desenvolvida
em Python para demonstrar controles defensivos,
avaliacao heuristica de riscos e integridade de
evidencias digitais.

O projeto utiliza exclusivamente dados sinteticos
em seu fluxo automatizado.

## Funcionalidades

- Auditoria heuristica de senhas.
- Simulacao local de autenticacao.
- Hash de senhas com salt.
- Bloqueio de tentativas de autenticacao.
- Registro de eventos de seguranca.
- Classificacao heuristica de riscos.
- Recomendacoes de mitigacao.
- Relatorios HTML.
- Dashboard bilingue.
- Exportacao CSV e JSON.
- Validacao de integridade SHA256.
- Validacao de caminhos e manifestos.
- Rejeicao de links simbolicos.
- Executor integrado com hardening obrigatorio.

## Tecnologias

- Python
- HTML
- CSS
- JavaScript
- JSON
- CSV
- SHA256
- unittest
- PowerShell
- Git

## Execucao recomendada

```powershell
python -m src.secure_platform
```

## Testes automatizados

```powershell
python -m unittest discover -s tests -v
```

## Homologacao anterior

- 110 testes executados.
- 110 testes aprovados.
- Zero falhas.
- Zero erros.
- Zero testes ignorados.

## Limitacoes

A classificacao de risco e educacional e heuristica.
Nao constitui certificacao de seguranca.

A integridade SHA256 nao substitui assinatura digital.

A validacao manual do navegador permanece pendente.

O laboratorio pratico Kali Linux, Metasploitable 2
e SMB permanece pendente.

## Uso etico

Utilizar somente em ambientes proprios ou
expressamente autorizados.

## Documentacao complementar

- [Architecture](architecture/platform-architecture.md)
- [Security Controls](security/security-controls.md)
- [Ethical Use](security/ethical-use.md)
- [Practical Lab Status](security/practical-lab-status.md)
- [Validation Guide](validation-guide.md)
- [Release Roadmap](release-roadmap.md)
