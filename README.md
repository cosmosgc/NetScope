# NetScope

Inspetor desktop local para tráfego de desenvolvimento autorizado. Python 3.12+,
PySide6, SQLite e TShark. Não envia capturas para serviços externos.

## Instalação (Windows 10/11)

```powershell
uv python install 3.12
uv sync --extra dev
uv run netscope doctor
uv run netscope gui
```

Instale [Wireshark/TShark](https://www.wireshark.org/download.html) separadamente.
O app procura no PATH e em `C:\Program Files\Wireshark\tshark.exe`.
Para captura ao vivo, instale [Npcap](https://npcap.com/). A interface não exige
elevação; permissões de captura dependem da instalação do driver.

## Uso

```powershell
uv run netscope import-capture captura.pcapng
uv run netscope import-capture laboratorio.pcap --store-content
uv run netscope sessions
uv run netscope events ID_DA_SESSAO
uv run netscope stats ID_DA_SESSAO
uv run netscope export ID_DO_ARTEFATO --destination ./exportados
uv run netscope delete-session ID_DA_SESSAO
uv run netscope cleanup
uv run netscope interfaces
uv run netscope capture --interface 1 --host 127.0.0.1 --port 5000 --store-content
uv run netscope capture --interface 7 --host 192.168.1.1 --port 1 --protocol icmp
```

Use `--config config.example.toml` **antes** do subcomando. Conteúdo e imagens
são salvos por padrão. Para somente metadados, desmarque **Salvar conteúdo
redigido e imagens** na UI, use `--no-store-content` na CLI ou configure
`privacy.store_content = false`. A opção explícita da sessão prevalece sobre
o TOML. Máscaras permanecem ativas; nenhum PCAP original é copiado.
Imagens completas e validadas são salvas também em `data/images/`, com nomes
SHA-256 e extensões `.png`, `.jpg`, `.webp` ou `.gif`. A pasta segue `app.data_dir`;
imagens repetidas são deduplicadas e removidas quando nenhuma sessão restante
as referencia (inclusive pela retenção). Para guardar cópias independentes,
use **Exportar objetos selecionados**.
HTTPS sem segredos compatíveis aparece como **Conteúdo criptografado**.
`import-capture --keylog caminho` passa um arquivo voluntário de segredos de
sessão ao TShark, sem guardá-lo em SQLite ou nos objetos.

## Demonstração e verificação

```powershell
uv run python examples/generate_fixtures.py
uv run netscope import-capture tests/fixtures/synthetic/http.pcap --store-content
uv run python examples/demo_server.py
# Em outro terminal:
uv run python examples/demo_client.py
uv run pytest -q
uv run ruff check .
uv run mypy src/netscope
```

Testes opcionais com os componentes reais, usando apenas servidores sintéticos
iniciados pelo próprio teste em loopback:

```powershell
$env:NETSCOPE_TEST_LIVE = "1"
$env:NETSCOPE_TEST_BROWSER = "1"
uv run pytest -q
uv run python scripts/verify_performance.py
```

O servidor Flask atende exclusivamente em loopback, com dados sintéticos.
As fixtures incluem TCP segmentado/retransmitido, JSON, PNG, compressão,
chunked, TLS, HTTP/2 multiplexado, WebSocket fragmentado e truncamento.
Testes de integração usam o TShark real quando
disponível. Testes da UI usam Qt offscreen.

## Navegador controlado (opcional)

```powershell
uv sync --extra dev --extra browser
uv run playwright install chromium
uv run netscope browser http://127.0.0.1:5000/messages --store-content
```

Cria contexto isolado e fecha ao atingir duração ou Ctrl+C. Restringe
requisições à origem exata selecionada, inclusive redirecionamentos.
Não importa perfis pessoais, não grava cabeçalhos nem corpos de requisição.

## Armazenamento e limites

- SQLite em `data/netscope.sqlite3`, WAL, chaves estrangeiras e índices.
- Objetos validados por hash em `data/objects/`, nomes internos, escrita atômica.
- JSON/texto redigidos **antes** da escrita. Hash é do conteúdo persistido;
  imagens preservam bytes originais. Máscaras heurísticas não anonimimizam
  todo conteúdo livre ou texto dentro de imagens.
- HTML é exibido como texto, SVG/binários não são executados nem abertos.
- Objetos parciais não são persistidos como completos.
- Importação em worker, transações de até 100 eventos e páginas de 200 linhas.
  Progresso indica eventos processados, sem percentual estimado.
- Eventos e mensagens usam tabela virtual (`QTableView`): a barra de rolagem
  percorre os resultados sem criar células individuais; cache limitado a oito
  páginas SQLite. Larguras de coluna são ajustáveis, sem recálculo por evento.
- Eventos, mensagens e imagens aparecem com os mais recentes primeiro. Durante
  atualização live, a seleção antiga continua visível e a página acompanha a
  posição nova do evento selecionado se chegarem registros acima dele.
- **Seguir últimos eventos** acompanha o fim da captura; **Limpar filtros**
  remove busca e intervalo temporal. `Ctrl+F` foca a busca.
- **Testar imagens** cria uma sessão local com PNG, JPEG, WebP e GIF sintéticos,
  abre a galeria e grava em `data/images/`. Não inicia conexão nem captura rede.
- Para reconhecer imagens em capturas live HTTPS de tráfego próprio, selecione
  o arquivo TLS key log opcional no diálogo de captura. Sem ele, HTTPS aparece
  como tráfego criptografado e os corpos das imagens não ficam disponíveis.
- Gráfico **bytes/s** da sessão, com último valor e pico, atualizado a cada
  segundo durante captura/importação. Mostra os últimos 120 segundos do tempo
  dos eventos, incluindo intervalos vazios. São bytes dos eventos registrados,
  não utilização total da placa; filtros da tabela não alteram esse gráfico.
- Controles **De** e **Até**, opcionais e inclusivos, filtram eventos, mensagens
  e imagens pelo horário local, com precisão de milissegundos. Intervalos
  invertidos são sinalizados e não executam consultas.
- Sessões ativas aparecem no histórico assim que iniciam. A página visível
  é atualizada a cada `ui.refresh_interval_ms` quando novos lotes são gravados,
  preservando paginação, filtros e seleção. Consultar uma sessão antiga não
  faz a interface retornar automaticamente à captura em andamento; o botão
  **Voltar à live** retorna explicitamente à última sessão de captura live,
  inclusive após ela ser concluída.
- A fonte e o processamento usam uma fila limitada a 32 eventos, com
  backpressure. Lotes pequenos também são gravados por prazo quando a fonte
  está ociosa; o timer da UI para ao concluir, cancelar ou fechar.
- Miniaturas da página atual em worker dedicado, com cache limitado a 16 MiB.
- A aba **Campos JSON** permite expandir objetos/arrays, selecionar campos e
  navegar por JSON Pointer (`/messages/0/text`). Contêineres grandes são
  carregados em páginas de 200 campos; o visualizador usa os objetos redigidos.
- Retenção de 7 dias aplicada na inicialização e por `cleanup`.
- Exportação somente dos IDs escolhidos, com manifesto de proveniência/hash.
- Exclusão de sessão preserva objetos ainda referenciados por outras sessões.
- Banco tem revisão Alembic `0001`; `alembic upgrade head` inicializa o schema.
- O diretório usa permissões restritas em POSIX. No Windows, herda as ACLs
  da pasta escolhida; prefira a pasta privada do usuário.

## Suporte e limitações

HTTP/1.1 usa a remontagem TCP, chunked e descompressão do TShark.
Pacotes de transporte também aparecem, portanto contagem de eventos não é
contagem de mensagens. Volume soma tamanhos dos eventos, não bytes únicos
na rede. Corpos HTTP sem enquadramento verificável permanecem parciais.
HTTP/2 agrupa por conexão TCP, stream e direção. O TShark decodifica HPACK,
remonta TCP e descomprime corpos; NetScope acompanha HEADERS/CONTINUATION,
DATA, END_STREAM, trailers, Content-Length e RST_STREAM. Streams concorrentes
e os dois sentidos de um mesmo stream mantêm estados independentes.

WebSocket em PCAP reconstrói texto/JSON e binários após o TShark remover o
mascaramento de transporte. Trata continuations, ping/pong/close intercalados,
frames separados por TCP, múltiplos frames no pacote e mensagens incompletas.
PNGs binários seguem a mesma validação da galeria. Extensões WebSocket com
bits RSV, incluindo permessage-deflate, ficam parciais, sem artefato.

Cada decodificador limita mensagens em progresso a 1.024 e buffers agregados
a quatro vezes o limite de objeto; descarte por limite gera evento parcial.
HTTP/2/WebSocket cifrados dependem da decodificação pelo TShark usando material
de sessão compatível. QUIC/HTTP/3 permanece em metadados.
Mensagens HTTP e WebSocket também podem ser coletadas pelo navegador.
Não há proxy transparente nem recuperação de conteúdo ponta a ponta.

Captura ao vivo usa subprocesso TShark com filtro BPF explícito, duração
e volume limitados; a UI encerra o processo ao parar/fechar.
TCP/UDP usam host e porta; ICMP pode ser selecionado com `--protocol icmp`
para validar uma interface física sem coletar corpos de aplicação. Um cliente
e servidor no mesmo host podem ser roteados pelo loopback mesmo quando o
servidor está vinculado ao IP Ethernet; para testar a placa use um peer
autorizado ou o gateway de laboratório.
O TShark/Npcap pode usar buffers/arquivos temporários próprios durante captura;
NetScope não arquiva pacotes. O app não instala drivers nem eleva privilégios.
O pipeline aplica backpressure pela fila limitada e pelo pipe; perdas de captura no
driver não são quantificadas nesta versão.

O ensaio sintético de 100 MB e consultas de 10 mil eventos foi executado no
Windows 11; resultados reproduzíveis em [docs/performance.json](docs/performance.json).
Esses resultados não são garantia para outras capturas ou máquinas.
Distribuição: `uv run pyinstaller netscope.spec`. TShark e Npcap não são
incluídos; suas licenças/instaladores são independentes.

Executável portátil: `dist/NetScope/NetScope.exe` (distribua a pasta inteira).
O perfil padrão usa `data/` relativo ao diretório de execução.

![Interface desktop](docs/netscope-desktop.png)

Verificação das novas fontes e captura da navegação JSON:

```powershell
uv run python examples/generate_fixtures.py
uv run python scripts/verify_protocols.py
```

![Navegação por campos JSON](docs/netscope-json.png)
