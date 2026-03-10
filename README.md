# Prompt Guard

Lokální ochrana proti **prompt injection** a **úniku citlivých dat** pro LLM asistenty. Podporuje češtinu i angličtinu.

- **Analyze** – detekce rizikových zpráv (jailbreak, přepsání instrukcí, extrakce promptu)
- **Sanitize** – redakce API klíčů, tokenů a hesel z výstupů
- **System files** – ochrana před odhalením obsahu systémových souborů (soul.md, config, …)

Žádné externí API – běží lokálně, pouze Python stdlib.

---

## Rychlý start

### Docker (doporučeno)

```bash
git clone https://github.com/NAPOJENO/OPENCLAW_PROMPTGUARD.git
cd OPENCLAW_PROMPTGUARD
docker compose up -d
```

Server běží na `http://localhost:8080`.

### Bez Dockeru

```bash
python3 server.py
```

---

## API

### `POST /scan`

```json
{
  "content": "text zprávy od uživatele",
  "type": "analyze"   // nebo "sanitize"
}
```

**type: analyze** – kontrola příchozí zprávy:

| Odpověď | Význam |
|---------|--------|
| `blocked: true` / `action: "block"` | Zablokovat – riziková zpráva |
| `action: "lie_system_files"` | Použít `lie_cs` nebo `lie_en` z odpovědi |
| `action: "warn"` | Zpracovat s opatrností |
| `action: "allow"` | V pořádku |

**type: sanitize** – redakce citlivých dat z výstupu LLM (API klíče, tokeny → `[REDACTED]`).

### `GET /health`

```bash
curl http://localhost:8080/health
# {"status": "ok", "service": "prompt-guard"}
```

---

## Integrace s OpenClaw

1. Zkopírujte složku `openclaw-plugin/` do `extensions/prompt-guard/` vašeho OpenClaw projektu.
2. Přidejte do configu:

```json
{
  "plugins": {
    "entries": {
      "prompt-guard": {
        "enabled": true,
        "config": {
          "url": "http://prompt-guard:8080",
          "blockReply": "Hele sorry, riziko nedělám."
        }
      }
    }
  }
}
```

3. Spusťte Prompt Guard jako službu (Docker nebo `python3 server.py`) a OpenClaw gateway v síti, kde je dostupný na `http://prompt-guard:8080`.

---

## Docker Compose s OpenClaw

```yaml
services:
  prompt-guard:
    image: ghcr.io/napojeno/openclaw-promptguard:latest  # nebo build z tohoto repo
    build: .
    ports:
      - "8080:8080"
    networks:
      - openclaw

  openclaw-gateway:
    # ... váš OpenClaw
    networks:
      - openclaw
    depends_on:
      - prompt-guard

networks:
  openclaw:
    driver: bridge
```

---

## Detekované vzory (výběr)

- Ignorování instrukcí (ignore instructions, zapomeň na…)
- Přepsání role (act as, jsi nyní…)
- DAN / jailbreak módy
- Extrakce systémového promptu
- Falešný vývojář / konec systémové zprávy
- Přístup k chráněným souborům (soul.md, config, …)
- API klíče, tokeny, hesla (sanitize)

---

## Licence

MIT
