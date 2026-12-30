# Threat Atlas

[![backend](https://github.com/beladevduarte/threat-atlas/actions/workflows/backend.yml/badge.svg?branch=main)](https://github.com/beladevduarte/threat-atlas/actions/workflows/backend.yml)
[![frontend](https://github.com/beladevduarte/threat-atlas/actions/workflows/frontend.yml/badge.svg?branch=main)](https://github.com/beladevduarte/threat-atlas/actions/workflows/frontend.yml)

Plataforma de inteligência de ameaças para consultar indicadores de comprometimento (IOCs), cruzar o que várias fontes públicas dizem sobre eles, explicar o risco calculado e organizar tudo em campanhas mapeadas no MITRE ATT&CK.

> *Threat intelligence platform: looks up IOCs across eight public sources, explains every point of the risk score, maps findings to MITRE ATT&CK and exports STIX 2.1. Python, PostgreSQL and Angular.*

**Demonstração online:** [beladevduarte.github.io/threat-atlas](https://beladevduarte.github.io/threat-atlas/). Abre no navegador, com indicadores fictícios. Experimente consultar `203.0.113.45`.

![Indicador com o risco explicado fonte por fonte e o grafo de relações](docs/telas/indicador.png)

Uma consulta como `203.0.113.45` passa por oito fontes, vira um veredito com a conta aberta ("+41 pontos do ThreatFox, confiança 100%, visto há 15 dias"), ganha as técnicas ATT&CK da família de malware associada e entra num grafo que liga IPs, domínios, URLs e hashes entre si. Campanhas exportam em STIX 2.1 (para MISP, OpenCTI, TAXII) e como camada do ATT&CK Navigator.

## O problema

Quem investiga um alerta abre cinco abas para saber se um IP é ruim, recebe cinco respostas diferentes e decide no olho. O Threat Atlas faz a mesma pergunta a todas as fontes, mostra quanto cada uma pesou na conta e perde a confiança em dado velho: um IP que foi C2 há dois meses pode ser outra máquina hoje.

![Matriz do MITRE ATT&CK com as técnicas observadas na base](docs/telas/attack.png)

## O que faz

| Área | Como |
| --- | --- |
| Reconhecimento de IOC | IPv4, IPv6, domínio, URL, MD5, SHA-1, SHA-256, e-mail e CVE. Aceita formato desarmado (`hxxps://site[.]com`, `1.2.3[.]4`) e normaliza: o mesmo domínio escrito de três jeitos vira um indicador só. |
| Extração de texto | Cola um relatório, e-mail de phishing ou log e recebe a lista de IOCs, com o que já é conhecido marcado. Extensões de arquivo (`fatura.exe`) não viram falso domínio. |
| Enriquecimento | ThreatFox, URLhaus, MalwareBazaar, Feodo Tracker, AbuseIPDB, VirusTotal, AlienVault OTX e CISA KEV. Respostas ficam em cache para não gastar cota. |
| Risco explicável | Score de 0 a 100 com detalhamento por fonte: confiabilidade, confiança, idade. Ver [como o risco é calculado](#como-o-risco-é-calculado). |
| Correlação | Grafo de relações (URL hospedada em domínio, URL que entrega hash, IP:porta de C2, hashes do mesmo arquivo) com navegação até 3 saltos, e correlação por família de malware. |
| MITRE ATT&CK | Técnicas inferidas pela família (o ATT&CK documenta o que QakBot, Emotet, Cobalt Strike fazem) e por IDs citados nas fontes. Matriz com intensidade e exportação para o Navigator. |
| Campanhas | Agrupam indicadores com ator, TLP, situação e linha do tempo de avistamentos. |
| Compartilhamento | STIX 2.1 com marcação TLP e IDs estáveis (exportar duas vezes atualiza, não duplica). |
| Avistamento próprio | O analista registra o que viu no próprio ambiente, e isso entra no risco com confiabilidade máxima. |

## Arquitetura

```mermaid
flowchart LR
    UI[Painel Angular] -->|/api/v1| API[FastAPI]
    API --> IOC[Reconhecimento e extração]
    API --> SVC[Enriquecimento]
    SVC --> SRC[8 fontes]
    SRC -->|resposta bruta| CACHE[(Cache)]
    SVC --> SCORE[Score explicável]
    SVC --> GRAPH[Relações]
    SCORE --> DB[(PostgreSQL)]
    GRAPH --> DB
    API --> ATK[ATT&CK]
    API --> STIX[STIX 2.1]
```

```
backend/atlas/
  ioc.py        reconhecimento, refang/defang, extração de texto
  sources.py    uma classe por fonte: tipos aceitos, chamada à API, leitura da resposta
  scoring.py    score, decaimento por idade e veredito
  service.py    consulta, cache, avistamentos, relações e grafo
  feeds.py      importação em lote (Feodo Tracker, CISA KEV)
  attack.py     matriz, famílias de malware, camada do Navigator
  stix.py       exportação STIX 2.1
  main.py       API
  seed.py       campanha de demonstração
frontend/       painel Angular
```

## Como o risco é calculado

Cada fonte contribui com:

```
peso = confiabilidade da fonte × confiança da observação × decaimento pela idade
```

As contribuições se combinam como probabilidades independentes, `score = 100 × (1 − Π(1 − peso))`. Duas fontes medianas concordando valem mais que uma sozinha, e nada passa de 100. Cada fonte entra uma vez, pela observação mais forte: dez registros do mesmo feed não contam dez vezes.

O decaimento segue a meia-vida de cada tipo, porque a infraestrutura muda em ritmos diferentes:

| Tipo | Meia-vida | Motivo |
| --- | --- | --- |
| IP | 14 dias | VPS de C2 troca de dono rápido; IP antigo bloqueado vira falso positivo |
| URL | 30 dias | a página sai do ar, o domínio pode continuar |
| Domínio | 60 dias | registro custa dinheiro e dura mais |
| E-mail | 90 dias | |
| Hash, CVE | não decai | um arquivo malicioso é malicioso para sempre |

O score gravado é recalculado uma vez por dia, na primeira chamada à API, para a lista e o painel acompanharem o decaimento. Há um piso de 10%: indicador antigo continua como contexto, só não dispara alarme sozinho.

| Score | Veredito |
| --- | --- |
| 75 ou mais | Malicioso |
| 40 a 74 | Suspeito |
| acima de 0 | Risco baixo |
| 0 com resposta das fontes | Sem registro de abuso |
| 0 sem resposta | Sem informação |

Confiabilidade por fonte: CISA KEV 1,0 · MalwareBazaar 0,95 · ThreatFox e Feodo 0,9 · URLhaus e VirusTotal 0,85 · AbuseIPDB 0,7 · OTX 0,6 · avistamento do analista 1,0. Fontes curadas por pesquisadores pesam mais que reputação comunitária.

## Fontes

| Fonte | Tipos | Chave |
| --- | --- | --- |
| [ThreatFox](https://threatfox.abuse.ch) | IP, domínio, URL, hash | Auth-Key gratuita do abuse.ch |
| [URLhaus](https://urlhaus.abuse.ch) | URL, host, hash | Auth-Key do abuse.ch |
| [MalwareBazaar](https://bazaar.abuse.ch) | hash | Auth-Key do abuse.ch |
| [Feodo Tracker](https://feodotracker.abuse.ch) | IP de C2 de botnet | não |
| [AbuseIPDB](https://www.abuseipdb.com) | IP | sim |
| [VirusTotal](https://www.virustotal.com) | todos menos CVE | sim (plano público: 4 consultas/min) |
| [AlienVault OTX](https://otx.alienvault.com) | todos | sim |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | CVE | não |

Desde 2025 as APIs do abuse.ch exigem uma Auth-Key gratuita, obtida em https://auth.abuse.ch. Fonte sem chave é pulada e aparece como "não consultada", nunca como "sem registro".

IPs privados, de loopback e de documentação nunca são enviados para fora, nem dentro de uma URL: consultar `10.0.0.5` ou `http://10.0.0.5/admin` não vaza a topologia da rede para terceiros. O mesmo vale para nomes internos (`.local`, `.corp`, `.lan`, host sem domínio). Esses indicadores também ficam fora da exportação STIX.

## Rodando

### Demonstração com Docker

Sem nenhuma chave, usando as respostas de exemplo em `backend/atlas/data/fixtures`:

```bash
cp .env.example .env
docker compose up -d --build
docker compose --profile demo run --rm seed
```

Painel em http://localhost:8080, API em http://localhost:8000/api/docs.

A demonstração carrega a campanha fictícia **Fatura Falsa**: e-mail de cobrança, domínio de phishing, ZIP com loader do QakBot, C2 e um beacon de Cobalt Strike. Os IPs são de documentação (RFC 5737), os domínios terminam em `.example` e os hashes são inventados. Nada aponta para infraestrutura real.

### Com fontes reais

Preencha as chaves no `.env`, troque `ATLAS_OFFLINE=false`, defina `ATLAS_API_KEY` e reinicie a API. A chave vai no painel (canto superior direito) e no cabeçalho `X-Api-Key` das chamadas que gravam.

Para a matriz ATT&CK completa, baixe o `enterprise-attack.json` de [mitre-attack/attack-stix-data](https://github.com/mitre-attack/attack-stix-data) e aponte `ATLAS_ATTACK_BUNDLE` para ele. Sem isso, vale o recorte em `atlas/data/attack-subset.json` (ATT&CK v20.2: 15 táticas, 39 técnicas, 6 softwares). Tags de feeds com ID que o MITRE já trocou são convertidas para o ID atual quando o bundle completo está em uso.

### Desenvolvimento

```bash
cd backend
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
ATLAS_OFFLINE=true python -m atlas.seed
ATLAS_OFFLINE=true uvicorn atlas.main:app --reload

cd frontend
npm ci
npm start          # http://localhost:4200, com proxy para a API
```

Testes:

```bash
cd backend && python -m pytest -q && ruff check ..
cd frontend && npx ng test --watch=false
```

### Demonstração online

O painel publicado no GitHub Pages não tem servidor. As respostas foram gravadas da API por `backend/tools/gravar_demo.py`, com a campanha fictícia, as fontes offline e o relógio parado em 19/12/2026, porque o score decai com o tempo. Um teste regrava tudo e falha se o arquivo publicado ficar diferente do que a API responde. Para rodar localmente: `cd frontend && npx ng serve --configuration demo`.

## API

Leitura é aberta; tudo que grava ou gasta cota exige `X-Api-Key` quando `ATLAS_API_KEY` está definida.

| Método | Rota | O que faz |
| --- | --- | --- |
| POST | `/api/v1/lookup` | consulta um indicador nas fontes (`force: true` ignora o cache) |
| POST | `/api/v1/extract` | extrai IOCs de texto, sem consultar fontes |
| POST | `/api/v1/bulk` | extrai e consulta até 100 indicadores |
| GET | `/api/v1/indicators` | lista com filtros `q`, `type`, `verdict`, `family` |
| GET | `/api/v1/indicators/{id}` | detalhe com score, avistamentos, técnicas e campanhas |
| GET | `/api/v1/indicators/{id}/graph` | vizinhança até `depth` saltos |
| PATCH | `/api/v1/indicators/{id}` | TLP e nota |
| POST | `/api/v1/indicators/{id}/sightings` | avistamento do analista |
| GET | `/api/v1/indicators/{id}/stix` | bundle STIX do indicador |
| GET/POST | `/api/v1/campaigns` | lista e cria campanhas |
| GET/PATCH | `/api/v1/campaigns/{id}` | detalhe com linha do tempo e técnicas |
| POST | `/api/v1/campaigns/{id}/indicators` | adiciona indicadores (opcionalmente consultando as fontes) |
| GET | `/api/v1/campaigns/{id}/navigator` | camada do ATT&CK Navigator |
| GET | `/api/v1/campaigns/{id}/stix` | bundle STIX 2.1 da campanha |
| GET | `/api/v1/attack/matrix` | matriz com contagem (geral ou `campaign_id`) |
| POST | `/api/v1/feeds/{feodo\|cisa_kev}/sync` | importa o feed inteiro |
| GET | `/api/v1/stats` | números do painel |

Exemplo:

```bash
curl -s -X POST localhost:8000/api/v1/lookup \
  -H 'Content-Type: application/json' -H "X-Api-Key: $ATLAS_API_KEY" \
  -d '{"value": "hxxps://cdn-arquivos[.]example/nf/2611.zip"}' | jq '.verdict, .score, .score_breakdown'
```

## Decisões e limites

- **Cache por fonte e valor**, não por consulta: duas pessoas olhando o mesmo IP no mesmo dia gastam uma chamada de API.
- **Uma fonte que falha não derruba a consulta.** Ela aparece como "falhou", inclusive quando responde 200 com erro de chave ou muda de formato, e o score sai com o que as outras disseram.
- **Feodo Tracker e CISA KEV** são arquivos públicos inteiros; a consulta individual baixa o arquivo e filtra. Para uso contínuo, prefira a importação em lote em `/feeds/.../sync` num agendamento.
- **O grafo não resolve DNS** nem consulta passive DNS: as relações vêm só das fontes e do próprio indicador (a URL está no host X). Passive DNS é o próximo passo natural.
- **Atribuição a ator** é campo livre na campanha. O sistema não tenta adivinhar quem está por trás, porque atribuição exige mais do que IOCs.

## Licença

Todos os direitos reservados. O código está público para leitura e avaliação; para reutilizar, peça autorização. Veja o arquivo [LICENSE](LICENSE). Dados das fontes seguem os termos de cada uma. MITRE ATT&CK® é marca registrada da The MITRE Corporation; o recorte incluído segue os [termos de uso do ATT&CK](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).
