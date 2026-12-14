# Atto

**A verificação do que os agentes de IA leem.** Antes de um agente ler uma página, citá-la, abrir um link, instalar um pacote, rodar um comando ou comprar algo, a Atto responde: dá para confiar no que ele recebeu? É seguro, é a mesma página que uma pessoa vê, tem instrução escondida, quem está por trás, o pacote é real, é conteúdo pago sem aviso.

> *Atto* é o prefixo de 10⁻¹⁸: acha o detalhe minúsculo que ninguém vê, como a instrução escondida numa página.

[English](README.md) · [Produtos](docs/PRODUCTS.md) · [API](docs/API.md) · [Self-hosting](docs/SELF_HOSTING.md) · [Open core](docs/OPEN_CORE.md) · [Esquema do veredito](docs/VERDICT.md) · [Detectores](docs/DETECTORS.md) · [Metodologia do índice](docs/METHODOLOGY.md)

```
$ curl -s localhost:8787/v1/verdict -d '{"package":"npm:lodahs","action":"install"}'
{ "decision": "block", "verdict": "malicious",
  "reasons": ["Reported as malicious (MAL-2025-25502)", "\"lodahs\" is one typo away from the popular \"lodash\""], … }
```

## Tudo é open source

Tudo o que faz a Atto funcionar está neste repositório e roda na sua máquina: os detectores, o motor de veredito, o coletor, a base que ele monta e os sete produtos. A Atto Cloud é este mesmo código rodando na nossa infraestrutura, com o que uma instância sozinha não tem (base construída a partir da web inteira ao longo do tempo, muitos pontos de coleta, revisão humana, SLA). Veja [docs/OPEN_CORE.md](docs/OPEN_CORE.md).

| Parte | Onde | Licença |
|---|---|---|
| **Motor, CLI, servidor MCP, SDK JS** (`atto-verify`) | [`packages/atto-verify`](packages/atto-verify) | Apache-2.0 |
| **SDK Python** | [`packages/atto-py`](packages/atto-py) | Apache-2.0 |
| **Plataforma** (`atto-server`: API, coletor, base, produtos) | [`apps/server`](apps/server) | AGPL-3.0 |

As bibliotecas que vão dentro do agente são Apache-2.0: qualquer produto pode usar. O servidor é AGPL-3.0: use, modifique, rode para você ou para a sua empresa; quem oferecer uma versão modificada como serviço para terceiros precisa publicar as mudanças.

## Produtos

| Produto | O que faz |
|---|---|
| **Atto Verdict** | Uma chamada antes do agente agir: `allow`, `warn`, `confirm` ou `block`, com motivos e assinatura |
| **Atto Open** | Motor, CLI, servidor MCP e SDKs, offline e grátis |
| **Atto Inject Feed** | Lista viva de páginas que escondem instruções para agentes, por URL ou como lista de hashes |
| **Atto Docs** | Lê a documentação de uma empresa como um agente lê e acha pacotes que qualquer um poderia registrar, pacotes de terceiros, domínios sem dono e instruções plantadas |
| **Atto Contact** | Esse telefone, e-mail ou site é mesmo da marca? Marcas provam seus canais; centrais falsas são encontradas |
| **Atto Merchant** | Antes de comprar: reputação da loja, oferta diferente para agentes, carrinho × pedido, recebedor do pagamento |
| **Atto Ledger** | Recibos assinados e encadeados do que cada agente leu e da decisão que recebeu; verificáveis offline |
| **Atto Index** | Relatório público e grátis de quanto cada serviço de busca entrega resultados maliciosos a agentes |

## Começar

```bash
git clone https://github.com/untoldstoriesai60-cmd/Atto && cd Atto
docker compose up -d                 # ou: npm install && npm start   (Node ≥ 22.13)
curl localhost:8787/health
```

No agente (Claude Code, Cursor, qualquer cliente MCP):

```bash
claude mcp add atto -e ATTO_API_URL=http://localhost:8787 -- npx -y -p atto-verify atto-mcp
```

No código:

```js
import { AttoClient } from 'atto-verify/client';
const d = await new AttoClient({ baseUrl: 'http://localhost:8787' }).verdict({ url, action: 'install' });
```

```python
from atto import AttoClient
AttoClient("http://localhost:8787").verdict(package="pypi:reqeusts", action="install")
```

Sem servidor nenhum, o motor funciona offline: `npx -p atto-verify atto check <url> --fetch --parity`.

## As seis perguntas de cada veredito

| Verificação | Pergunta |
|---|---|
| `safety` | É seguro? Domínios imitando marcas, `marca.com.golpe.io`, `curl … \| sh`, listas de bloqueio, denúncias de fraude |
| `parity` | O agente recebe a mesma página que uma pessoa? |
| `hidden_instructions` | Há texto para o agente escondido das pessoas? 14 técnicas de CSS/HTML, comentários, atributos, Unicode invisível, descrições de ferramentas WebMCP, texto escondido por JavaScript; padrões em mais de 10 línguas, incluindo português |
| `provenance` | Quem está por trás, e desde quando? Idade do domínio, domínio que expirou e foi registrado de novo, subdomínio sequestrável |
| `packages` | O pacote é real? Nomes parecidos, nomes inventados por IA, alertas `MAL-*` do OSV, pacote citado na documentação de uma empresa mas publicado por outra pessoa |
| `sponsored` | É conteúdo pago ou oferta manipulada? Promoção escondida, preço maior para agentes, itens a mais no carrinho |

"Limpo" significa *estes detectores não acharam nada*, não uma garantia. Cada achado traz a evidência e uma confiança, para que uma pessoa possa conferir ou [contestar](.github/ISSUE_TEMPLATE/false_positive.md).

## Contribuir

Padrões de injeção em novas línguas, técnicas novas de esconder texto, marcas, pacotes e casos de falso positivo são as contribuições mais úteis. Veja [CONTRIBUTING.md](CONTRIBUTING.md).
