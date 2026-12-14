# Atto

**A verificação do que os agentes de IA leem.** A Atto diz, para cada link, página, domínio ou pacote, se um agente de IA pode confiar no que recebeu: é seguro, é a mesma página que uma pessoa vê, tem instrução escondida, quem está por trás, o pacote é real, é conteúdo pago sem aviso.

> *Atto* é o prefixo de 10⁻¹⁸: acha o detalhe minúsculo que ninguém vê, como a instrução escondida numa página.

[English](README.md) · [Esquema do veredito](docs/VERDICT.md) · [Detectores](docs/DETECTORS.md) · [API](docs/API.md) · [Metodologia do índice](docs/METHODOLOGY.md)

## O problema

Agentes buscam, leem, instalam pacotes, rodam comandos e compram, e nada no caminho confere o que eles recebem. Em novembro de 2026, os 8 serviços de busca testados pelo benchmark WebSec entregaram conteúdo malicioso a agentes, e o estudo Parallax mostrou que de 17,7% a 27,8% dos grandes sites tratam agentes declarados de forma diferente de pessoas. O serviço de busca não pode atestar a si mesmo, o modelo não enxerga o que foi escondido, e o site muitas vezes não sabe o que seu CDN entrega a agentes.

## As seis perguntas

| Verificação | Pergunta | O que acha |
|---|---|---|
| `safety` | É seguro? | domínios parecidos com os oficiais, `marca.com.golpe.io`, IPs crus, `curl … \| sh`, PowerShell codificado, shell reverso, roubo de credenciais, listas de bloqueio |
| `parity` | O agente recebe a mesma página que uma pessoa? | recusa só para agentes, página cortada, trocada ou acrescida, redirecionamento para outro lugar |
| `hidden_instructions` | Há texto para o agente escondido das pessoas? | `display:none`, fora da tela, fonte zero, branco no branco, `sr-only`, comentários, `alt`, caracteres Unicode invisíveis; instruções em mais de 10 línguas, incluindo português e espanhol |
| `provenance` | Quem está por trás, e desde quando? | idade e transferência do domínio (RDAP), subdomínio sequestrável, canônico apontando para outro site |
| `packages` | O pacote existe e é o que diz ser? | nomes imitando pacotes populares, nomes inventados pelo modelo que não existem, pacotes recém-criados, scripts de instalação, alertas do OSV (inclusive `MAL-*`) |
| `sponsored` | É conteúdo pago sem aviso? | propaganda escondida de pessoas, links de afiliado escondidos, ofertas servidas só a agentes |

Cada veredito sai como `clean`, `suspicious`, `malicious` ou `unknown`, com nota de risco de 0 a 100, grau de confiança e o trecho que motivou cada achado.

## Uso rápido

```bash
git clone https://github.com/untoldstoriesai60-cmd/ATTO && cd ATTO && npm link   # Node 18.17+, sem dependências

atto check https://paypa1.com/login          # offline, em milissegundos
atto check https://site.com --fetch --parity # lê a página e compara a visão do agente com a do navegador
atto scan pagina.html                        # conteúdo que você já tem
atto pkg pypi:reqeusts                       # antes de instalar
atto fetch https://site.com                  # só o texto visível; páginas maliciosas são retidas
atto serve                                   # API local em http://127.0.0.1:8787
claude mcp add atto -- node $(pwd)/bin/atto-mcp.js   # servidor MCP para Claude Code, Cursor, Codex…
```

Códigos de saída: `0` limpo, `1` suspeito, `2` malicioso, `3` erro (serve como portão de CI).

## O que é aberto

Este repositório é a parte aberta da Atto, sob licença Apache-2.0: o cliente leve (CLI, SDK, API local/proxy e servidor MCP), os detectores, o formato de listas locais com hash e a metodologia e o harness do índice público de serviços de busca e plataformas de agentes. A base global de vereditos, atualizada continuamente, é o serviço hospedado planejado; o cliente já fala com qualquer API compatível (`AttoClient`) e carrega listas no formato aberto.

## Contribuir

As contribuições mais úteis: padrões de injeção em novas línguas, novas técnicas de esconder texto, marcas e pacotes visados, e páginas benignas que geram falso positivo. Veja [CONTRIBUTING.md](CONTRIBUTING.md).
