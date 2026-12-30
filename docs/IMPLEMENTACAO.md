# NetScope 0.1 — entrega e evidências

Implementação do inspetor offline, captura local e adaptador opcional de navegador,
com reconstrução HTTP/1.1, HTTP/2 e WebSocket e navegação por campos JSON.
A especificação original está preservada em `NETSCOPE_PROJETO.md`.

## Executar

```powershell
uv run netscope gui
# Ou:
.\dist\NetScope\NetScope.exe
```

A pasta `dist/NetScope` contém a distribuição portátil inteira. TShark e
Npcap são dependências instaladas separadamente. O modo navegador é
disponibilizado pela CLI, com o extra `browser` e Chromium.

## Ambiente validado

- Windows 11, Python 3.12.11.
- PySide6 6.12.1; TShark/Wireshark 5.0.1.
- Dependências exatas em `uv.lock`.
- Dados de teste exclusivamente sintéticos.

## Aceitação

| Critério da especificação | Evidência executada |
|---|---|
| Abrir PCAP/PCAPNG e contar eventos | Ambos importados, 31 eventos por amostra |
| Rejeitar inválidos e arquivos acima do limite | Testes de assinatura, tamanho e arquivo truncado |
| JSON dividido em segmentos TCP | Remontagem com retransmissão, conteúdo e máscaras conferidos |
| PNG reconstruído com SHA-256 correto | Hash igual à fixture original, dimensões 32 × 24 |
| Imagem truncada não é completa | Nenhum objeto persistido; fluxo incompleto sinalizado |
| TLS sem segredos exibe apenas metadados | Evento `encrypted`, sem artefato |
| Máscaras em tokens/cookies | JSON aninhado, cabeçalhos, URL e inspeção do SQLite/objetos |
| Escopo e limites de sessão | Escopo/volume/cancelamento e captura real de servidor loopback |
| Não executar conteúdo ativo extraído | HTML/SVG sem artefato no perfil padrão; visualizador textual Qt |
| Exportar somente a seleção | Um objeto escolhido + manifesto; seleção inválida rejeitada |
| Exclusão com referências compartilhadas | Deduplicação entre sessões, cascata e coleta de órfãos |
| UI responsiva durante importação | Teste Qt e ensaio de 100.056.652 bytes |

Também testados: gzip, chunked, retenção, encerramento de subprocesso,
fechamento da UI durante importação, miniaturas, CLI e navegador Chromium
real com máscaras e bloqueio de requisições/redirecionamentos fora da origem.

### Resultados

```text
69 passed in 87.80s
ruff: All checks passed!
mypy: Success: no issues found in 40 source files
PyInstaller: Build complete!
Executável: janela principal confirmada, fechamento normal, ExitCode=0
```

O executável foi recompilado com HTTP/2, WebSocket e árvore JSON. A checagem
de inicialização com espera de 15 segundos confirmou a janela; o fechamento
normal retornou código 0. A primeira checagem, de 5 segundos, foi insuficiente.

- Relatório pytest: `docs/tests.xml`.
- Ensaio de desempenho: `docs/performance.json`.
- Verificação do executável: `docs/packaging.json`.
- Captura da UI: `docs/netscope-desktop.png`.
- Reconstrução HTTP/2/WebSocket: `docs/protocols.json`.
- Campos JSON na UI: `docs/netscope-json.png`.
- Validação Ethernet: `scripts/verify_ethernet_icmp.py`, escopo
  `host 192.168.1.1 and icmp` na interface Npcap 7 (Ethernet).
- Resultado da captura Ethernet: `docs/ethernet-live.json`.
- 100 MB sintéticos com tabela virtual: 21,729 s; 2.121 ciclos de
  heartbeat Qt, maior intervalo de 30,42 ms nesse ensaio.
- Filtros sobre 10 mil eventos: 24,11–37,63 ms.

Essas medições são de uma carga UDP sintética específica, não um limite
garantido para qualquer captura.

## Organização implementada

- `capture/`: validação de arquivo, TShark em streaming, escopo, sessões,
  cancelamento, captura local e navegador isolado.
- `protocols/`: evento normalizado, HTTP/1.1, HTTP/2 por stream/direção,
  WebSocket por mensagem, TLS em metadados, buffers limitados e sinalização
  de remontagem incompleta.
- `artifacts/` e `privacy/`: classificação, imagens, limites, máscaras.
- `storage/`: SQLite/SQLAlchemy, revisão Alembic, objetos atômicos por hash,
  índices, retenção e exclusão referencial.
- `ui/`: sessões, eventos, mensagens, galeria assíncrona, fluxos,
  estatísticas, configurações e exportação.
- `services/`: exportação explícita com manifesto.
- `examples/`: servidor/cliente loopback e geração de PCAP/PCAPNG sintético.
- `tests/`: testes unitários e integrações reais.

## Limites desta versão

QUIC/HTTP/3 permanece em metadados. HTTP/2 e WebSocket em PCAP agora têm
reconstrução e testes com o TShark real. Extensões WebSocket com RSV, como
permessage-deflate, permanecem parciais, sem artefatos. O navegador coleta respostas HTTP e frames
WebSocket recebidos, sem registrar formulários ou frames enviados; o teste
Chromium desta entrega cobre HTTP e escopo, não WebSocket.

Importação de segredos TLS é encaminhada ao TShark e não persistida; não foi
validada com uma sessão TLS decodificável nesta entrega. Nenhum conteúdo
criptografado é inferido.

Fluxos e estatísticas são apresentados como dados estruturados; não há ainda
gráficos avançados, plugins, instalador MSI ou validação Linux/macOS.
Metadados HTTP sem enquadramento verificável ficam parciais.
As limitações de buffers do TShark e das máscaras heurísticas estão no README.

## Ampliação HTTP/2, WebSocket e JSON

Testes de integração validam streams HTTP/2 concorrentes (1, 3, 5), request
e response simultâneos no mesmo stream, HEADERS/CONTINUATION divididos em TCP,
retransmissão, DATA intercalado, múltiplos frames por pacote, gzip, trailers,
Content-Length divergente e EOF sem END_STREAM. O PNG deve manter o SHA-256
da fixture; JSON passa pelas máscaras antes da persistência.

WebSocket cobre texto/JSON e PNG binário fragmentados, direções intercaladas,
mascaramento do cliente, ping/pong durante mensagens, múltiplos frames no
mesmo pacote, EOF sem FIN e frame TCP truncado. Testes adicionais cobrem
continuação órfã, close durante mensagem, UTF-8 inválido e limites de memória.

A aba **Campos JSON** oferece árvore expansível por demanda, tipos, seleção
de valores, JSON Pointer com escapes `~0` e `~1`, arrays e paginação de 200
campos. Testes Qt verificam navegação aninhada, conteúdo redigido, retorno à
raiz, dados inválidos e limpeza ao selecionar outro evento.

## Filtro temporal e sessões ativas

### Persistência e imagens por padrão

A configuração padrão habilita persistência de conteúdo redigido e imagens na
UI, CLI, importação e navegador. `--no-store-content`, a caixa da UI ou
`privacy.store_content = false` permitem somente metadados.
Imagens validadas recebem cópias atômicas em `data/images/<sha256>.<extensão>`,
deduplicadas por conteúdo. A exclusão/expiração mantém imagens compartilhadas
até a última referência desaparecer.

Os testes de navegador verificam arquivos PNG/JPEG/WebP/GIF byte a byte;
os testes de CLI verificam importação com o padrão e opt-out. Testes adicionais
verificam a caixa da UI, configuração desabilitada, imagens incompletas/inválidas
e limpeza das cópias sem referências.

Eventos, mensagens e imagens são ordenados do timestamp mais recente para o
mais antigo. Em atualizações live, se novas linhas deslocarem a seleção para
outra página, a interface reposiciona a página para mantê-la visível.
**Testar imagens** cria uma sessão local sem rede, salva PNG/JPEG/WebP/GIF
sintéticos e seleciona a galeria.

Eventos e mensagens usam `QTableView` com `EventTableModel`, contagem SQL e
cache LRU de até oito páginas. A rolagem acessa páginas sob demanda e não cria
objetos por célula. As consultas de página e contagem ainda são síncronas;
o cache limita materialização, não elimina o custo SQL de grandes offsets.
Colunas têm largura ajustável sem `ResizeToContents` em cada atualização.
Galeria mantém paginação e miniaturas em worker.

O gráfico apresenta bytes/s dos eventos da sessão em 120 buckets de um segundo,
com intervalos vazios preenchidos por zero, último valor e pico. A janela termina
no último evento registrado e não representa largura de banda física da placa.
É atualizado a cada segundo enquanto existe worker ativo, independentemente dos
filtros da tabela. **Seguir últimos eventos**, **Limpar filtros**, gráfico
ocultável e `Ctrl+F` complementam os controles.

`tests/integration/test_virtual_table.py` verifica navegação até a linha 3.000,
limite de cache, seleção de detalhes fora da primeira página, filtro/reset e
somatório por segundo com buckets vazios.

Os controles **De/Até** usam `Repository.events(after=..., before=...)` com
limites inclusivos em horário local. Cada limite pode ser ativado separadamente;
um intervalo invertido mostra erro e limpa os resultados. Alterar filtros volta
à primeira página. O intervalo se aplica a Eventos, Mensagens e Imagens.

O worker informa a criação da sessão e a contagem mais recente de eventos
persistidos. Um timer Qt agrega notificações e consulta apenas a página visível,
mantendo offset, seleção e filtros; páginas inalteradas não são redesenhadas.
A conclusão da captura atualiza o histórico sem trocar a sessão que o usuário
está consultando. Quando uma sessão live fica em segundo plano, o botão
**Voltar à live** re-seleciona explicitamente essa sessão; ele permanece
disponível após a conclusão para revisar a última captura ao vivo.

A leitura da fonte usa uma fila limitada a 32 eventos. O consumidor grava até
100 eventos por transação ou ao vencer o prazo configurado, inclusive durante
ociosidade da fonte. Cancelamento encerra a fonte/TShark e aguarda a thread.

`tests/integration/test_ui_time_live.py` verifica:

- limites inclusivos e unilaterais em eventos, mensagens e galeria;
- intervalo inválido e reinício da paginação ao alterar o filtro;
- novos lotes visíveis **antes** do fim de importação e captura;
- preservação da página, seleção e filtros durante atualização;
- histórico consultável sem ser substituído pela sessão ativa;
- lote pequeno persistido com fonte ociosa e encerramento da thread/timer.

## TLS autorizado, navegador WebSocket e Ethernet

`tests/integration/test_tls_secrets.py` gera certificado ECDSA e servidor HTTPS
em loopback, usa Chromium para produzir um arquivo de segredos TLS efêmero,
captura exclusivamente o host/porta do serviço, importa primeiro sem segredos
(somente `encrypted`) e depois com o arquivo voluntário. A segunda importação
reconstrói JSON e PNG pelo TShark; SHA-256, máscaras e exportação seletiva são
verificados. O arquivo de segredos, chave privada, tokens, cookies e valores
de corpo não aparecem no SQLite, objetos ou manifesto.

O Python `ssl` deste Windows encerra o processo ao ativar `keylog_filename`
(`OPENSSL_Uplink ... no OPENSSL_Applink`), portanto o teste usa a opção
efêmera `--ssl-key-log-file` do Chromium controlado, sem guardar a chave no
NetScope. O teste cobre TLS 1.2 e 1.3. O diretório temporário é removido ao
final.

`tests/integration/test_browser_websocket.py` usa servidor aiohttp sintético
e Chromium real. Verifica mensagens recebidas, JSON dividido em mensagens,
frame binário como metadado sem artefato, máscara do cliente removida pela API,
mensagem enviada/ack preservados, bloqueio de WebSocket de outra porta/origem,
redação e exportação. `browser_args` só é usado pelo teste para contornar a
verificação de rede local do Chromium ao rotear WebSockets; o padrão da
aplicação não desabilita essa verificação. O bootstrap da página evita
`route.fetch` no documento inicial, que causava
`ERR_BLOCKED_BY_LOCAL_NETWORK_ACCESS_CHECKS` antes de a rota WebSocket ser
estabelecida.

Teste realizado na Ethernet física local:

```text
interface: 7 (Ethernet)
scope: host 192.168.1.1 and icmp
session_status: cancelled
errors: []
events: 1
protocols: ["DATA"]
all_events_in_scope: true
artifacts: 0
process_stopped: true
```

O gateway respondeu a 3 pings e o TShark confirmou 4 quadros ICMP na mesma
interface. O NetScope persistiu somente um evento no filtro/limite da sessão;
nenhum artefato foi criado. A tentativa HTTP contra um serviço no próprio
`192.168.1.95` produziu zero eventos porque o Windows usa loopback nesse caso,
não por falha do TShark; isso não é apresentado como validação de tráfego
Ethernet.
