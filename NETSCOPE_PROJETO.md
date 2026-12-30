# NetScope — Especificação de projeto Python

## 1. Visão do projeto

NetScope é um analisador de tráfego de rede semelhante, em propósito, a um inspetor de protocolos: em vez de priorizar a visualização de pacotes brutos, apresenta comunicações HTTP, mensagens, respostas JSON e imagens reconstruídas em uma interface amigável.

O objetivo é depurar aplicações próprias, APIs, serviços locais e sessões de navegador iniciadas pelo próprio usuário, bem como analisar arquivos PCAP/PCAPNG provenientes de ambientes em que exista autorização explícita.

**Plataforma inicial:** Windows 10/11 e Python 3.12 ou superior (validar compatibilidade das dependências na implementação).
**Expansão futura:** Linux e macOS.
**Funcionamento inicial:** local, sem servidor externo e sem envio automático de capturas.

## 2. Escopo e limites

| Fonte | Metadados de rede | Mensagens | Imagens |
|---|---|---|---|
| PCAP de HTTP | Sim | Se o fluxo estiver completo e legível | Se o objeto estiver completo |
| PCAP de HTTPS | Sim, conforme protocolo | Não por padrão | Não por padrão |
| PCAP + segredos de sessão fornecidos pelo usuário | Sim | Se a sessão e o protocolo forem compatíveis | Se a reconstrução for possível |
| Navegador próprio em sessão de depuração | Metadados de aplicação | HTTP/JSON/WebSocket, conforme API | Respostas acessíveis ao navegador |
| Aplicação Flask própria instrumentada | Metadados de aplicação | Sim | Sim, conforme configuração |
| Tráfego com conteúdo protegido por criptografia ponta a ponta | Metadados disponíveis | Não | Não |

A aplicação não deve prometer acesso a qualquer mensagem que circule pela rede. Em redes com switches, por exemplo, uma interface normalmente não recebe todo o tráfego de outros dispositivos. HTTPS, QUIC e criptografia ponta a ponta têm limitações diferentes. Imagens também podem estar fragmentadas, comprimidas, em cache ou ausentes da captura.

Não implementar coleta silenciosa, obtenção de credenciais, redirecionamento de dispositivos de terceiros, quebra de criptografia ou contorno de controles de segurança. A captura de conteúdo deve ser explicitamente limitada ao ambiente próprio ou autorizado.

### 2.1. Limites de visibilidade da rede

O NetScope usa a captura fornecida pelo adaptador de rede através do TShark/Npcap.
Marcar **todos os pacotes visíveis** não transforma a máquina em um observador
de toda a rede: em Ethernet com switch, tráfego unicast de outros dispositivos
normalmente não chega ao adaptador. Para uma análise autorizada de terceiros é
necessário um TAP, uma porta configurada com SPAN/port mirroring ou um ambiente
de laboratório equivalente. Em Wi-Fi, modo monitor e descriptografia são
restrições adicionais.

Mesmo quando um pacote é capturado, o conteúdo pode continuar indisponível por
HTTPS sem segredos de sessão, QUIC, criptografia ponta a ponta, cache do cliente,
compressão não reconstruída ou fragmentação incompleta. A UI deve diferenciar
**não capturado**, **criptografado**, **parcial** e **não suportado**, em vez de
apresentar esses casos como mensagens vazias.

## 3. Arquitetura

```mermaid
flowchart TD
    A[Captura local autorizada] --> D[Adaptadores de entrada]
    B[PCAP ou PCAPNG importado] --> D
    C[Browser / API de teste próprios] --> D
    D --> E[Normalização de eventos]
    E --> F[Reconstrução e classificação]
    F --> G[Máscara de dados sensíveis]
    G --> H[SQLite e armazenamento de objetos]
    H --> I[Interface desktop]
    H --> J[Exportação explícita]
```

### Separação de responsabilidades

- **Capture manager:** controla sessões, filtros de escopo, interface de rede, início e parada.
- **Source adapters:** importação PCAP, integração opcional com TShark e coleta de eventos de uma aplicação própria.
- **Protocol engine:** interpreta metadados, fluxos e objetos reconstruídos; delega protocolos complexos a ferramentas especializadas.
- **Artifact extractor:** classifica texto, JSON e imagens e registra integridade e proveniência.
- **Privacy layer:** aplica máscaras, limites, políticas de retenção e exclusão de campos sensíveis.
- **Storage:** indexa sessões e objetos, controla arquivos temporários e armazenamento persistente.
- **UI:** consome dados normalizados sem depender diretamente do mecanismo de captura.

**Decisão de arquitetura:** usar Python para orquestração, processamento de eventos, visualização e armazenamento; aproveitar o TShark para dissecação e reconstrução de protocolos, sem tentar reimplementar o Wireshark em Python.

**Estado implementado:** o MVP já possui CLI, importação PCAP/PCAPNG, captura live
via TShark, reconstrução HTTP/HTTP2/WebSocket, armazenamento SQLite/Alembic,
redação de dados, artefatos JSON/imagem, galeria Qt, exportação, filtros,
paginação, atualização live e empacotamento PyInstaller. O modo de navegador
controlado é opcional e permanece separado da captura de pacotes.

## 4. Bibliotecas e ferramentas recomendadas

| Componente | Ferramenta | Uso |
|---|---|---|
| Interface desktop | PySide6 | Janelas, tabelas, galeria, visualização de detalhes |
| Captura e dissecação | Wireshark / TShark | Motor externo de protocolos e reconstrução |
| Driver Windows | Npcap | Suporte à captura de interfaces locais |
| PCAP e testes de pacotes | Scapy | Dependência de desenvolvimento para geração de amostras e testes |
| Tipagem e validação | Pydantic | Modelos de eventos e configuração |
| Persistência | SQLite + SQLAlchemy | Sessões, índices, metadados |
| Migrações | Alembic | Evolução do banco |
| Imagens | Pillow | Verificação, dimensões e miniaturas |
| Identificação de tipo | filetype | Identificação complementar por assinatura binária |
| JSON | Biblioteca padrão json | Validação e formatação |
| Configuração | TOML / pydantic-settings | Configuração local e perfis de teste |
| CLI | Typer | Importação e administração de sessões |
| Testes | pytest | Testes unitários e integração |
| Qualidade | Ruff e mypy | Lint, formatação e tipos |
| Empacotamento | PyInstaller | Distribuição desktop |
| Navegador de teste | Playwright opcional | Captura de eventos de uma sessão controlada |
| Observabilidade opcional | mitmproxy | Proxy explícito para cliente de teste próprio |

TShark e Npcap são dependências externas: instalar separadamente, detectar sua presença e mostrar instruções quando estiverem ausentes. Não presumir que podem ser redistribuídos junto ao executável; verificar licenças antes de empacotar.

Preferir PySide6 no MVP para manter a interface local. FastAPI + frontend web pode ser uma alternativa futura, com porta local e autenticação.

## 5. Estrutura do repositório

```text
netscope/
  pyproject.toml
  README.md
  config.example.toml
  src/
    netscope/
      __main__.py
      cli.py
      config.py
      capture/
        manager.py
        interfaces.py
        scope.py
        tshark_adapter.py
        pcap_reader.py
        browser_adapter.py
      protocols/
        base.py
        engine.py
        http.py
        http2.py
        reassembly.py
        websocket.py
      artifacts/
        classifier.py
      privacy/
        redaction.py
      storage/
        models.py
        repository.py
        object_store.py
        migrations/
      ui/
        main_window.py
        gallery.py
        json_view.py
        event_table.py
      services/
        export.py
        image_test.py
  tests/
    unit/
    integration/
    fixtures/
      synthetic/
  examples/
    demo_server.py
    demo_client.py
```

## 6. Entradas de dados

### 6.1. Importação de captura (primeira prioridade)

- Selecionar arquivo PCAP/PCAPNG local.
- Validar tamanho, formato e extensão.
- Processar por lotes sem carregar arquivos gigantes na RAM.
- Exibir progresso, cancelamento, avisos sobre captura parcial e estatísticas.
- Identificar conexões, protocolos e objetos suportados.
- Nunca estabelecer conexões com os endereços presentes na captura.

### 6.2. Captura local autorizada

- Seleção manual de interface e perfil de ambiente de teste.
- Exigir escopo explícito (por exemplo, serviço próprio em loopback ou destino de laboratório previamente configurado).
- Mostrar claramente quando a captura estiver ativa.
- Aplicar escopo antes de persistir o conteúdo; não iniciar captura ampla por padrão.
- Configurar duração, limite de tamanho, retenção e tipos de conteúdo.
- Isolar o processo de captura da interface gráfica e executar apenas o componente que precisar de privilégios elevados.
- Interromper o subprocesso ao pausar, finalizar sessão ou fechar a aplicação.

### 6.3. Navegador de teste controlado

Integrar opcionalmente Playwright para criar uma sessão de teste isolada e registrar requisições, respostas e eventos WebSocket disponíveis pela API de automação. Esse modo é uma fonte de eventos de aplicação, não uma captura de pacotes.

- Abrir perfil de navegador dedicado, sem importar perfis pessoais.
- Limitar captura aos domínios de desenvolvimento configurados.
- Registrar apenas tipos de resposta autorizados.
- Exibir claramente quando o modo de inspeção estiver ativo.
- Não registrar campos de login, cookies, tokens ou cabeçalhos de autorização.

### 6.4. HTTPS autorizado

Para capturas próprias, permitir selecionar voluntariamente um arquivo de segredos de sessão TLS produzido pelo cliente controlado. O analisador especializado pode então interpretar os fluxos suportados. Não armazenar a chave em SQLite, logs, exportações ou histórico recente.

Quando não houver segredos compatíveis, apresentar apenas metadados e a indicação **Conteúdo criptografado**.

Para um projeto Flask, a alternativa mais simples e previsível é instrumentar requisições e respostas de uma instância de desenvolvimento própria ou usar um proxy explicitamente configurado no cliente de teste. Desabilitar a coleta de corpos no ambiente de produção.

## 7. Pipeline de processamento

1. Receber pacotes, eventos ou objetos da fonte escolhida.
2. Normalizar protocolo, timestamp, direção, identificadores e origem.
3. Agrupar conexões e, quando aplicável, fluxos de aplicação.
4. Reconstruir dados usando o motor especializado.
5. Verificar tamanho, tipo MIME e integridade.
6. Classificar mensagens e imagens.
7. Aplicar a política de privacidade antes da persistência.
8. Registrar metadados e, quando permitido, objetos em disco.
9. Atualizar a UI por lotes.

### Contratos do pipeline

| Entrada | Saída mínima | Falha esperada |
|---|---|---|
| Pacote sem corpo reconstruível | Evento com protocolo, origem, destino, tamanho e status | `unsupported` ou `encrypted` |
| Resposta HTTP completa | Evento `complete` e artefato validado quando permitido | Evento `partial` sem artefato completo |
| Corpo declarado como imagem | Artefato somente após assinatura, MIME, dimensões e limite passarem | Aviso de tipo inválido ou limite excedido |
| Evento com conteúdo desabilitado | Metadados e status, sem bytes persistidos | Nunca criar artefato a partir do corpo |
| Erro do TShark/adaptador | Sessão `failed` com aviso genérico | Encerrar subprocesso e não registrar conteúdo no erro |

O consumidor da UI deve tratar `rows` como uma projeção paginada do banco, não
como a fila de captura. A captura pode continuar enquanto a página visível é
atualizada; a seleção é identificada pelo ID do evento e não pela posição da
linha.

### Ciclo de vida da sessão

1. `running`: a sessão e seu escopo são registrados antes de iniciar a fonte;
   eventos são anexados em lotes e o progresso pode ser exibido.
2. `complete`: a fonte terminou normalmente e os objetos completos foram
   persistidos.
3. `cancelled`: o usuário interrompeu a captura; eventos já persistidos podem
   permanecer como dados parciais da sessão.
4. `limited`: duração ou volume atingiu o limite configurado.
5. `failed`: ocorreu erro de processamento; a UI mostra somente uma mensagem
   segura e o banco conserva o diagnóstico de estado, não o conteúdo da exceção.

`finish()` deve ser idempotente para permitir encerramento por cancelamento,
erro e fechamento da UI sem deixar uma sessão indefinidamente ativa.

### Modelo comum de evento

```python
from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class TrafficEvent:
    flow_id: str
    timestamp: float
    source: str
    destination: str
    protocol: str
    direction: Literal["request", "response", "unknown"] = "unknown"
    content_type: str | None = None
    size_bytes: int = 0
    status: Literal["complete", "partial", "encrypted", "unsupported"] = "unsupported"
    body: bytes | None = None
    summary: str = ""
    frame_number: int = 0
    warning: str = ""
```

`session_id` e `artifact_id` não pertencem ao evento transitório: são relações
atribuídas pelo repositório ao persistir a sessão e o artefato. Manter separado o
evento de rede do artefato extraído. Um pacote não equivale a uma mensagem
completa e uma imagem pode depender de vários pacotes.

### Reconstrução de protocolos

- **HTTP/1.1:** considerar divisão TCP, retransmissões, Content-Length, chunked encoding e respostas comprimidas.
- **HTTP/2:** agrupar por fluxo da camada HTTP/2, além da conexão de transporte.
- **HTTP/3:** tratar como suporte futuro; depende do motor QUIC e da disponibilidade de segredos de sessão compatíveis.
- **WebSocket:** associar mensagens à sessão, distinguindo texto, binário e frames de controle; sinalizar fragmentação.
- **TLS:** registrar estado criptografado ou decodificado, sem tentar inferir conteúdo ausente.
- **Truncamento:** jamais apresentar dados parciais como arquivo completo.

## 8. Extração de conteúdo

| Tipo | Tratamento |
|---|---|
| text/plain | Texto com encoding identificado e limites |
| application/json | JSON formatado com navegação por campos |
| text/html | Texto escapado ou visualização segura, sem executar scripts |
| image/png | Validar, gerar miniatura e disponibilizar objeto autorizado |
| image/jpeg | Validar dimensões e gerar miniatura |
| image/webp | Validar e apresentar imagem |
| image/gif | Miniatura estática inicialmente |
| image/svg+xml | Não renderizar conteúdo ativo diretamente |
| application/octet-stream | Metadados; não abrir automaticamente |
| Tipo desconhecido | Classificar como desconhecido, sem executar |

Para cada artefato, manter hash SHA-256, origem, fluxo, MIME, tamanho, caminho interno e condição de reconstrução. Usar nomes internos gerados pelo app em vez de nomes vindos da rede.

Mensagens JSON podem receber identificadores de campo configuráveis, como text, message, type e content em APIs de teste próprias. Evitar inferir automaticamente conversas privadas de protocolos desconhecidos.

## 9. Interface proposta

### Janela principal

```text
+------------------------------------------------------------------+
| NetScope  | Abrir captura | Nova sessão | Parar | Configurações   |
+------------------+-----------------------------------------------+
| Sessões          | Filtro: protocolo / origem / tipo / horário   |
| Fluxos           +-----------------------------------------------+
| Mensagens        | Hora       Protocolo  Tipo         Tamanho    |
| Imagens          | 12:00:01   HTTP       JSON          1.4 KB    |
| Estatísticas     | 12:00:02   HTTP       image/png    48.1 KB    |
|                  +-----------------------------------------------+
|                  | Detalhes do evento / JSON / imagem / avisos   |
+------------------+-----------------------------------------------+
| Sessão local autorizada | 128 eventos | 3 imagens | 1 parcial   |
+------------------------------------------------------------------+
```

### Telas

- **Sessões:** histórico, origem, intervalo de tempo, tamanho e status.
- **Fluxos:** lista de conversas técnicas, protocolos, origem/destino e direção.
- **Mensagens:** linha do tempo de textos e JSON provenientes de serviços autorizados.
- **Galeria:** miniaturas, filtros de formato, dimensões, origem, hash e exportação individual.
- **Estatísticas:** distribuição de protocolos, volume por minuto, eventos incompletos.
- **Detalhes:** metadados, visualização de resposta e motivo de indisponibilidade.
- **Configurações:** escopo, limites, políticas de armazenamento, privacidade e dependências.

Não exibir automaticamente conteúdos HTML ativos, nem carregar imagens externas para montar prévias.

## 10. Banco de dados

| Tabela | Campos principais |
|---|---|
| sessions | id, name, source_type, started_at, ended_at, scope, status |
| flows | id, session_id, protocol, source, destination, first_seen, last_seen |
| events | id, flow_id, timestamp, direction, content_type, size_bytes, status |
| artifacts | id, event_id, mime_type, sha256, relative_path, width, height, size_bytes, status |
| annotations | id, event_id, note, created_at |
| settings | key, value |
| audit_events | id, session_id, action, timestamp, details |

Criar índices para session_id, flow_id, timestamp, MIME e hash. Usar transações em lotes e restrições de integridade referencial.

Armazenar objetos grandes em diretório próprio, separados dos metadados SQLite. Imagens iguais podem compartilhar armazenamento por hash, mantendo referências independentes. O mecanismo de exclusão deve remover o objeto apenas quando nenhuma referência permanecer.

## 11. Configuração inicial

```toml
[app]
data_dir = "./data"
mode = "offline"

[capture]
require_explicit_scope = true
max_session_seconds = 600
max_capture_mb = 100

[privacy]
store_raw_packets = false
store_content = true
mask_sensitive_fields = true
retention_days = 7
allow_remote_upload = false

[artifacts]
max_object_mb = 10
max_image_pixels = 20000000
allowed_mime = ["text/plain", "application/json", "image/png", "image/jpeg", "image/webp", "image/gif"]

[ui]
refresh_interval_ms = 250
```

Esses são valores ajustáveis pelo usuário. A configuração atual salva conteúdo
redigido e imagens por padrão; a UI e a CLI oferecem opt-out explícito. O
arquivo TOML pode alterar esse padrão para ambientes que desejem somente
metadados.

## 12. Segurança e privacidade

- Trabalhar exclusivamente com tráfego próprio ou expressamente autorizado.
- Capturas e objetos são dados potencialmente sensíveis e entradas não confiáveis.
- Mascarar Authorization, Cookie, Set-Cookie, senhas, tokens e chaves de API; revisar também URLs e corpos. Máscaras heurísticas não garantem anonimização completa.
- Manter dados localmente e restringir as permissões de acesso.
- Não incluir conteúdo bruto em logs de falhas.
- Usar nomes internos, caminhos normalizados e escrita atômica.
- Validar formatos antes de interpretar imagens; limitar tamanho descomprimido, dimensões e tempo de processamento.
- Não executar binários, JavaScript, HTML ativo ou macros extraídos.
- Oferecer limpeza de sessão e exportação voluntária com indicação do conteúdo.
- Não expor API na rede por padrão.
- Usar subprocessos sem shell, argumentos validados e encerramento controlado.
- Se for necessário guardar segredos temporários, usar o mecanismo seguro do sistema e minimizar seu tempo de vida.

## 13. Desempenho

- Worker separado do thread da UI.
- Fila limitada entre captura, processamento e armazenamento.
- Backpressure: registrar eventos descartados quando a taxa exceder a capacidade.
- Atualização de tabelas em lote e paginação.
- Decodificação e geração de miniaturas sob demanda.
- Cache de miniaturas com limite de espaço.
- Rotação de capturas e políticas de retenção.
- Processamento de grandes arquivos em streaming quando possível.

Metas iniciais de teste: abrir amostras de 100 MB sem bloquear a UI; atualizar filtros em até 500 ms para uma sessão indexada de 10 mil eventos. Esses números são objetivos, não benchmarks medidos.

## 14. Ambiente de demonstração seguro

Criar um servidor Flask de teste em loopback e um cliente de demonstração que transita somente dados sintéticos:

| Endpoint | Conteúdo de teste |
|---|---|
| GET /health | JSON de disponibilidade |
| GET /messages | Lista fictícia de mensagens |
| POST /messages | Mensagem de teste |
| GET /images/sample.png | Imagem geométrica gerada localmente |
| GET /large | Resposta sintética para testar limites |

Gerar capturas PCAP sintéticas ou capturar a comunicação desse ambiente próprio para testar o pipeline. Não utilizar dados pessoais reais nas fixtures.

## 15. Testes de aceitação

| Critério | Estado | Evidência |
|---|---:|---|
| Abrir PCAP/PCAPNG válido e mostrar contagem | ✅ | `test_tshark.py` |
| Rejeitar arquivo inválido ou incompatível sem travar | ✅ | `test_tshark.py` |
| Reconstruir JSON dividido em segmentos | ✅ | `test_application_protocols.py` |
| Reconstruir imagem e conferir SHA-256 | ✅ | `test_image_defaults.py`, `test_live.py` |
| Não classificar imagem truncada como completa | ✅ | `test_tshark.py`, `test_image_defaults.py` |
| Não mostrar conteúdo TLS sem segredo compatível | ✅ | `test_tls_secrets.py` |
| Mascarar tokens e cookies sintéticos | ✅ | `test_privacy_storage.py`, `test_json_view.py` |
| Respeitar escopo, duração e cancelamento | ✅ | `test_live.py` |
| Não executar conteúdo ativo extraído | ✅ | `test_json_view.py` |
| Exportar somente objetos selecionados | ✅ | `test_image_defaults.py` |
| Remover sessão e objetos sem referências | ✅ | `test_privacy_storage.py` |
| Manter UI responsiva e seleção durante refresh live | ✅ | `test_ui_time_live.py`, `test_virtual_table.py` |

## 16. Roadmap

### Fase 1 — MVP offline
- Estrutura Python, CLI e integração com TShark.
- Importação de PCAP e normalização.
- Extração HTTP de objetos e mensagens sintéticas.
- SQLite e tela básica de eventos.
- Galeria de imagens, privacidade e exportação.

### Fase 2 — Captura local
- Seleção manual de interface, escopo e limite.
- Processamento incremental.
- Status em tempo real e controle de sessão.
- Configuração e testes Windows.

### Fase 3 — Protocolos e fontes adicionais
- WebSocket em ambiente de teste.
- Eventos de navegador controlado.
- Importação voluntária de segredos TLS próprios.
- HTTP/2 e suporte a conteúdo comprimido conforme o motor.

### Fase 4 — Distribuição
- Instalador, detecção de dependências e documentação.
- Linux e macOS.
- Melhoria de busca, desempenho e testes de segurança.
- Plugins para esquemas de APIs próprias.
- Relatórios HTML estáticos, sem scripts de conteúdo capturado.

## 17. Telegram e mensageria de terceiros

Capturar pacotes não é uma integração de mensagens. Telegram, Signal e outros
clientes podem usar criptografia própria, além de TLS, e não devem ser tratados
como HTTP/JSON apenas porque o cliente usa a internet. Portanto, o NetScope não
promete reconstruir mensagens ou imagens desses aplicativos a partir de uma
interface Ethernet ou Wi-Fi.

Quando houver autorização e uma necessidade legítima de integração, as opções
devem ser implementadas como uma fonte separada, nunca como tentativa de
descriptografar o tráfego:

- **TDLib:** cliente oficial de baixo nível para uma conta autorizada, com
  atualizações de mensagens e download de mídia acessível à conta.
- **Bot API:** adequada para mensagens e mídia recebidas por um bot, limitada
  aos chats e permissões desse bot; `getFile` permite baixar arquivos.
- **Exportação do Telegram Desktop:** fonte offline de JSON/HTML e mídia
  exportada pelo próprio usuário.

Uma futura integração deve exigir autenticação explícita, armazenar tokens e
sessões em mecanismo seguro, oferecer revogação, registrar a origem da sessão e
deixar claro que permissões da API podem expor conteúdo sensível. A integração
não faz parte do MVP de captura TShark.

## 18. Estado de entrega e verificação

O repositório atual contém uma implementação funcional do MVP no Windows:

- CLI `netscope` e GUI PySide6;
- importação de PCAP/PCAPNG sem conexão com os endereços capturados;
- captura live com escopo, cancelamento e limites;
- HTTP, HTTP/2, WebSocket e conteúdo comprimido conforme reconstrução do TShark;
- JSON redigido, PNG/JPEG/WebP/GIF validados, hash SHA-256 e miniaturas;
- SQLite com migração Alembic, retenção, limpeza e exportação explícita;
- ordenação mais-recente-primeiro, paginação virtual e atualização incremental;
- galeria com tiles de tamanho fixo para evitar sobreposição durante refresh live;
- botão **Testar imagens** com quatro amostras locais, sem acesso externo;
- build PyInstaller em `dist-gallery-fix/NetScope/NetScope.exe`.

Comandos de verificação:

```powershell
uv run pytest -q
uv run ruff check .
uv run mypy src/netscope
uv run pyinstaller --noconfirm netscope.spec
```

Os testes de integração live e de navegador são opt-in e usam servidores
sintéticos em loopback. O teste de captura live do repositório confirmou
reconstrução e persistência de imagens HTTP; imagens servidas do cache do
navegador não geram pacotes novos e precisam ser recarregadas.

## 19. Documentação oficial

- Wireshark: https://www.wireshark.org/docs/wsug_html/
- Manual do TShark: https://www.wireshark.org/docs/man-pages/tshark.html
- Npcap: https://npcap.com/
- Scapy: https://scapy.readthedocs.io/
- PySide6: https://doc.qt.io/qtforpython-6/
- Playwright Python: https://playwright.dev/python/
- mitmproxy: https://docs.mitmproxy.org/
- SQLAlchemy: https://docs.sqlalchemy.org/
- Pillow: https://pillow.readthedocs.io/

A documentação do Wireshark confirma a possibilidade de exportar objetos HTTP
reconstruídos, incluindo imagens, e a necessidade de segredos TLS para a
descriptografia de sessões compatíveis. A documentação oficial do Telegram
descreve TDLib, Bot API e a exportação do Desktop; essas alternativas devem ser
preferidas à inspeção de pacotes para conteúdo de mensageria. As demais
bibliotecas são recomendações de arquitetura; suas versões e interfaces
específicas devem ser validadas na implementação.

---

**Resultado:** um inspetor visual local para desenvolvimento e análise
autorizada, com foco em eventos HTTP, JSON e imagens reconstruídas. Este
documento combina a especificação, os limites de segurança e o estado atual da
implementação; novas fontes de mensageria devem permanecer isoladas do
pipeline de captura de pacotes.
