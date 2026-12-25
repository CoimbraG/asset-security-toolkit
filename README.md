# Asset Security Toolkit

Audita modelos e places do Roblox (`.rbxm`, `.rbxl`, `.rbxmx`, `.rbxlx`) **sem abrir o Studio e sem executar nada**. Procura backdoors, scripts escondidos e executáveis disfarçados, guarda o hash de cada arquivo e separa só o que passou na auditoria e tem licença registrada.

Funciona pela linha de comando, com Node.js e sem dependências npm.

*English: offline static auditor for Roblox models and places. It finds known backdoor patterns, hidden or obfuscated scripts and disguised executables without opening Studio or running any code. Messages are in Brazilian Portuguese.*

## Instalar

Precisa de **Node.js 22.15 ou mais novo**.

```
git clone https://github.com/CoimbraG/asset-security-toolkit
cd asset-security-toolkit
node bin/asset-security.js --help
```

## Conferir um arquivo ou pasta

```
node bin/asset-security.js check modelo.rbxm
node bin/asset-security.js check pasta/ --json
```

`check` não grava nada. Exemplo com um script que esconde o `require` depois de 300 espaços:

```
QUARANTINE      modelo.rbxm
    [CRITICAL] whitespace_hidden_code: código após 300 espaços (escondido fora da tela do editor) com chamada sensível
    [CRITICAL] script camuflado ('Welding') carregando código remoto
    [HIGH_RISK] require(1234567) → módulo não consultado
    Welding:1  require(1234567)()
    Welding:1  require(1234567)()
1 arquivo(s): QUARANTINE 1
```

| Resultado | Quer dizer |
|---|---|
| `APPROVED` | Nenhum padrão conhecido foi encontrado |
| `REVIEW_REQUIRED` | Alguém precisa olhar antes de usar |
| `UNSCANNED` | Alguma parte não foi analisada, como o que uma imagem mostra ou o que um áudio diz |
| `QUARANTINE` | Risco alto ou crítico: não use |

Código de saída: `0` nada bloqueado, `1` há arquivo bloqueado, `2` erro. Com `--strict`, `check` também devolve `1` quando algo não está `APPROVED`.

## O que é verificado

| Tipo | Verificações |
|---|---|
| Scripts em modelos, places e `.lua`/`.luau` | `require` por ID (direto, calculado, dividido em linhas ou escondido em `getfenv`), `loadstring`, código empurrado para fora da tela, payload codificado, sinais de ofuscação, admin escondido, webhooks, APIs de executor de exploit, chaves e tokens |
| Modelos e places | Estrutura do arquivo, nomes invisíveis, `LinkedSource`, textos e nomes impróprios, marcas conhecidas nos nomes |
| PNG, JPEG, WebP, PSD | Assinatura, estrutura, dados anexados depois do fim, metadados e GPS (PSD: só o cabeçalho) |
| MP3, OGG | Estrutura e etiquetas de autoria |
| ZIP | Caminhos que saem da pasta, links, senha, bomba de compressão. Os arquivos de dentro **não** são auditados |
| `.blend` | Scripts embutidos, drivers e bibliotecas. Só com `--blender <caminho do Blender>`, que abre o arquivo com scripts desativados |
| Qualquer arquivo | Executável com extensão trocada e extensão que não combina com o conteúdo |

## Cuidar de uma biblioteca

```
node bin/asset-security.js scan biblioteca
node bin/asset-security.js verify biblioteca
node bin/asset-security.js approve biblioteca --to aprovados
```

- **`scan`** calcula o SHA-256 de cada arquivo, marca duplicatas, audita e escreve `REPORT.md` e `records.jsonl` em `.asset-security/`. Use `--state <pasta>` para mudar o lugar. Arquivos que não mudaram usam o cache.
- **`verify`** mostra o que mudou, sumiu ou apareceu desde o último `scan`.
- **`approve`** copia para `aprovados/assets/` só o que atende a todas as condições e registra o motivo de cada decisão em `aprovados/register.json`. Se algo deixa de atender, a cópia que a ferramenta criou é retirada.

A biblioteca é só lida. A ferramenta recusa uma pasta de estado ou de destino que fique dentro dela.

### Licenças e revisões manuais

A licença é decisão sua. Crie `.asset-security/reviews.json` usando o SHA-256 que está em `records.jsonl`:

```json
{
  "<sha256>": {
    "license": { "id": "MIT", "usage": "full", "source_verified": true, "attribution": "Autor, link" },
    "technical": { "level": "LOW_RISK", "note": "Li o script inteiro" }
  }
}
```

- `license`: `approve` só libera com `usage: "full"` e `source_verified: true`.
- `technical`, `content`, `ip` e `account`: trocam o nível automático daquela parte. O motivo automático continua no registro. Rode `scan` de novo depois de mudar.

### Módulos remotos

Um `require(id)` traz código que não está no arquivo e que o dono pode trocar. Por isso todo ID desconhecido é bloqueado. Depois de conferir um módulo, informe o veredito com `--modules modulos.json`:

```json
{
  "1234567": { "verdict": "LOW_RISK", "name": "MinhaLib", "creator": "EuMesmo", "category": "known" }
}
```

## Limpar uma cópia

```
node bin/asset-security.js sanitize modelo.rbxm --to modelo-limpo.rbxm
```

Transforma em comentário só as linhas maliciosas confirmadas e audita o resultado. O original não é alterado e um arquivo existente não é sobrescrito. Se ainda sobrar risco alto, nada é gravado. Webhook, VM ofuscada e `LinkedSource` pedem decisão humana.

Teste a cópia no Studio: o script pode depender do que foi removido.

## Limites

- A análise é por regras. **`APPROVED` não prova que um asset é seguro**: um backdoor novo ou bem disfarçado pode passar.
- Módulos remotos e mídias citadas por ID não são baixados. A ferramenta não acessa a internet.
- O conteúdo de imagens e áudios não é interpretado; por isso eles saem como `UNSCANNED` até uma revisão manual.
- As listas de palavras e marcas são curtas e geram alarmes falsos.
- Testado no Windows 11 com Node.js 26.

## Desenvolver

```
npm test
```

| Arquivo | Papel |
|---|---|
| `lib/rbx_format.js` | Lê os formatos binário (LZ4, zstd) e XML |
| `lib/inspect.js` | Regras de script, texto, imagem e áudio |
| `lib/classify.js` | Transforma os achados em nível e resultado |
| `lib/files.js` | Reconhece o formato pelo conteúdo e audita um arquivo |
| `lib/library.js` | Inventário, cache, verificação e aprovação |
| `lib/sanitize.js` | Regrava a cópia sem as linhas maliciosas |

Os testes usam arquivos criados na memória; nenhum asset de terceiros faz parte do repositório.

## Licença

[MIT](LICENSE)
