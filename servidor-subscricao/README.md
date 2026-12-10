# Serviço de Streaming — Servidor de Subscrições

Servidor de subscrições de 30 dias (renováveis), com pagamento manual
(M-Pesa / e-Mola). A Samara cria um nome de utilizador e uma palavra-passe
para cada subscritor; o subscritor entra na app com esses dados.
Sem pagamento dentro da app, sem gateway de pagamento.

**Zero dependências externas** — só Node.js (módulos `node:http`,
`node:crypto` e `node:fs`). Corre em qualquer lugar com `node server.js`.

## O que está aqui

- `server/server.js` — o servidor (API + painel de admin estático)
- `server/Dockerfile` — imagem Docker
- `server/render.yaml` — configuração para o Render (plano gratuito)
- `server/data/` — dados em ficheiros JSON (`users.json`, `admins.json`)
- `admin/` — ficheiros do painel de administração (servidos em `/`)

## API

| Método | Rota | Descrição |
|---|---|---|
| GET | `/api/health` | `{"ok":true}` |
| POST | `/api/admin/setup` | Criar o **primeiro** admin (só se ainda não existir nenhum) |
| POST | `/api/admin/login` | Login de admin → `{"token": "..."}` |
| GET | `/api/admin/users` | Listar subscritores (token de admin) |
| POST | `/api/admin/users` | Criar subscritor — `days`: 30 (subscrição) ou 1 (teste de 24 h) |
| POST | `/api/admin/users/:id/renew` | Renovar — soma `days` (se já expirou, conta a partir de agora) |
| POST | `/api/admin/users/:id/disable` | Desactivar conta |
| POST | `/api/admin/users/:id/enable` | Reactivar conta |
| POST | `/api/admin/users/:id/password` | Alterar a palavra-passe |
| DELETE | `/api/admin/users/:id` | Apagar subscritor |
| POST | `/api/login` | Login do subscritor (vincula o dispositivo no 1.º login) |
| GET | `/api/session` | Validar a sessão do subscritor |

Regras: uma conta = um dispositivo (o `deviceId` fica vinculado no
primeiro login; outro dispositivo é recusado com `device_mismatch`).
As palavras-passe são guardadas com hash `scrypt` + salt — nunca em texto
simples. Os tokens de sessão duram 7 dias.

## (a) Correr localmente

```bash
cd server
node server.js
# Servidor em http://localhost:3000
```

Para outra porta: `PORT=8080 node server.js`.

**Primeira utilização** — criar a conta de admin (uma só vez):

```bash
curl -X POST http://localhost:3000/api/admin/setup \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"ESCOLHE-UMA-PALAVRA-PASSE-FORTE"}'
```

Depois disto, o `/api/admin/setup` fica bloqueado (`admin_exists`).
Não existe nenhuma palavra-passe de admin pré-definida — és tu que a crias.

## (b) Publicar no Render (plano gratuito)

1. **Criar conta no Render** — vai a [render.com](https://render.com) e
   cria uma conta gratuita (podes entrar com o GitHub, Google ou e-mail).
2. **Preparar o código** — coloca a pasta `server/` num repositório
   GitHub (ou usa o botão de upload do Render). O repositório só precisa
   dos ficheiros `server.js`, `Dockerfile` e `render.yaml`.
3. **Criar o serviço** — no painel do Render: **New → Web Service** →
   escolhe o repositório → **Root Directory: `server`** (ou a pasta onde
   está o `server.js`).
4. **Plano gratuito** — em *Instance Type* escolhe **Free**.
5. **Comando de arranque** — `node server.js` (já vem no `render.yaml`).
6. **Variável PORT** — o Render define a variável `PORT` automaticamente.
   Não precisas de a criar; o servidor lê-a sozinho. (No `render.yaml`
   já está o valor de exemplo `10000`.)
7. **Deploy** — carrega em **Create Web Service** e espera que o deploy
   termine. O Render dá-te um endereço, por exemplo
   `https://servico-streaming-subs.onrender.com`.
8. **Criar a conta de admin** (uma só vez, logo após o primeiro deploy):

```bash
curl -X POST https://O-TEU-ENDERECO.onrender.com/api/admin/setup \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"ESCOLHE-UMA-PALAVRA-PASSE-FORTE"}'
```

   Guarda bem esta palavra-passe — é a tua chave do painel de admin.
   A partir daqui, entras no painel em `https://O-TEU-ENDERECO.onrender.com/`.

> Nota: no plano gratuito o serviço "adormece" após algum tempo sem
> utilização e demora alguns segundos a acordar no primeiro acesso.
> É normal — basta esperar.

## (c) Ligar a app (APK) ao servidor

Na app, na definição **«URL do servidor»**, escreve o endereço do
deploy, por exemplo:

```
https://servico-streaming-subs.onrender.com
```

Sem `http://` a mais no fim e sem `/` no fim. A app usa esse endereço
para o login (`/api/login`) e para validar a sessão (`/api/session`).
Enquanto testas no computador, podes usar `http://localhost:3000`.

## (d) Cópias de segurança (backup)

Todos os dados — subscritores, datas de expiração e admins — estão nos
ficheiros dentro da pasta `server/data/` (`users.json` e `admins.json`).

- **Faz uma cópia dessa pasta** regularmente (por exemplo, uma vez por
  semana) e guarda-a num sítio seguro (o teu computador, Google Drive, etc.).
- Para restaurar, basta copiar os ficheiros de volta para `server/data/`
  e reiniciar o servidor.
- **Nunca partilhes estes ficheiros** — contêm as palavras-passe com hash
  e os dados dos teus subscritores.

> Atenção: no plano gratuito do Render, os ficheiros do servidor podem
> ser apagados quando o serviço reinicia. Por isso, o backup da pasta
> `data/` é mesmo importante — é ele que garante que não perdes os teus
> subscritores.
