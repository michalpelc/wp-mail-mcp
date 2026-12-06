# Instalacja ręczna — instrukcja polska

[English](INSTALL.md) · [Wymagania platformy](PLATFORM.md) · [Testy](TESTING.md)

Dotyczy wersji `1.0.0`. Nie podłączaj na początku ważnej skrzynki. Przed utworzeniem usług sprawdź, czy na obecnym koncie ChatGPT jest dostępna oficjalna opcja dodania własnego serwera MCP. Jeśli nie, przerwij; nie zmieniaj abonamentu ani nie korzystaj z Sites. Vercel Hobby tylko do dozwolonego użytku osobistego, Upstash Free w granicach limitów.

## 1. Przygotowanie lokalne

Pobierz [oficjalne archiwum ZIP](https://github.com/michalpelc/wp-mail-mcp/releases/download/v1.0.0/WP-Mail-1.0.0.zip) i [plik SHA-256](https://github.com/michalpelc/wp-mail-mcp/releases/download/v1.0.0/WP-Mail-1.0.0.zip.sha256) z [wydania v1.0.0](https://github.com/michalpelc/wp-mail-mcp/releases/tag/v1.0.0). W katalogu pobierania sprawdź sumę poleceniem `shasum -a 256 -c WP-Mail-1.0.0.zip.sha256` (macOS) lub `sha256sum -c WP-Mail-1.0.0.zip.sha256` (Linux). Użyj zaufanej kopii skryptu `scripts/verify_release.py` do weryfikacji manifestu z parametrem `--expected-version 1.0.0`. Rozpakuj zweryfikowaną paczkę do nowego katalogu. Dokumentacja na main może być nowsza od niezmiennego tagu. Zainstaluj Python 3.12, Git (opcjonalnie), Vercel CLI z oficjalnego źródła, Node.js i Lua lub texlua do odpowiednich testów. W terminalu macOS/Linux, z katalogu projektu:

```sh
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r src/requirements.txt -r requirements-test.txt
python -m pip check
python scripts/check_runtime.py
python -m pytest -q
```

Windows PowerShell: aktywacja `.venv\Scripts\Activate.ps1` po utworzeniu środowiska poleceniem `py -3.12 -m venv .venv`; pozostałe polecenia Python analogiczne. Nie zmieniaj polityki bezpieczeństwa systemu tylko w celu aktywacji; można uruchomić `.venv\Scripts\python.exe` bez aktywacji. Nie uruchamiaj testów z rzeczywistymi sekretami. Jeśli instalacja pinów lub test nie przechodzi, zapisz błąd bez sekretów; nie zastępuj wersji innymi. Sprawdzenie pinów nie stanowi skanu CVE.

## 2. Poczta i Redis

Załóż niezależne konto testowe WP albo użyj własnego dedykowanego konta. W ustawieniach WP sprawdź dostęp dla klienta zewnętrznego oraz właściwą metodę uwierzytelnienia (hasło aplikacji, jeżeli dostępne). Backend używa IMAP TLS `imap.wp.pl:993` i SMTP TLS `smtp.wp.pl:465`. Nie wyłączaj TLS. W Upstash Console utwórz oddzielną bazę Redis w planie Free, o ile dostępna. Skopiuj z panelu prywatny REST URL i token z prawem zapisu; nie token tylko do odczytu. Baza obsługuje m.in. atomowe SET NX EX, GETDEL i EVAL. Nie współdziel jej z inną instancją.

## 3. Klucze

Uruchom lokalnie (wynik zawiera sekrety; zapisz je w menedżerze haseł, nigdy w czacie, repozytorium lub logach):

```python
import hashlib, secrets
owner = secrets.token_hex(32)
print('Owner key (tylko dla właściciela):', owner)
print('MCP_OWNER_KEY_HASH:', hashlib.sha256(owner.encode()).hexdigest())
print('WP_BRIDGE_TOKEN:', secrets.token_urlsafe(48))
print('WP_SEND_SIGNING_KEY:', secrets.token_urlsafe(48))
```

Kod można zapisać lokalnie jako skrypt i uruchomić Pythonem. Nie zapisuj jego wyniku do repozytorium. Surowy owner key nie jest zmienną Vercela; na serwer trafia wyłącznie jego SHA-256.

## 4. Vercel

Utwórz własny projekt, ustal stabilny adres HTTPS. W Settings → Environment Variables dodaj poniższe wartości do środowiska produkcyjnego **nowego testowego projektu**; nie kopiuj konfiguracji z innej instalacji. Plik `.env.example` to wzór, nie wczytuje się automatycznie.

| Zmienna | Wartość |
|---|---|
| `WP_PUBLIC_BASE_URL` | własny stabilny origin HTTPS, np. `https://your-mail-project.vercel.app`, bez ścieżki, portu lub parametrów |
| `WP_EMAIL` | własny login WP |
| `WP_APP_PASSWORD` | własne hasło akceptowane przez WP dla klienta zewnętrznego |
| `WP_BRIDGE_TOKEN` | wygenerowany niezależny token (min. 32 znaki) |
| `MCP_OWNER_KEY_HASH` | 64 małe znaki hex, SHA-256 owner key |
| `WP_MAIL_REDIS_KV_REST_API_URL` | własny HTTPS REST URL Upstash |
| `WP_MAIL_REDIS_KV_REST_API_TOKEN` | własny token REST z zapisem |
| `WP_SEND_SIGNING_KEY` | oddzielny klucz losowy (min. 32 znaki) |
| `WP_SEND_ENABLED` | zawsze `false` |
| `WP_OWNER_APPROVED_SEND_ENABLED` | początkowo `false` |
| `WP_DOWNLOAD_REQUIRE_OWNER_SESSION` | `true` |
| `WP_CHAT_FILE_STRICT_HOSTS` | `true` |

Pozostałe opcje limitów, sesji i dokładnych hostów dostarczania plików opisano w `.env.example` i angielskiej instrukcji. Nie dodawaj wildcardów ani cudzych URL. Jeżeli używasz lokalnie prywatnego środowiska z wyeksportowanymi zmiennymi, `python scripts/check_config.py` kontroluje kształt bez wypisywania wartości, ale nie sprawdza rzeczywistego logowania.

Wdróż tylko `src/` (nie cały backup):

```sh
cd src
vercel login
vercel link
# Sprawdź wybrany zespół i projekt; nie wybieraj cudzej instancji.
vercel --prod
```

To ręczne polecenia dla nowego projektu, nie CI/CD. Upewnij się, że build używa Python 3.12 i wszystkich pinów. Zachowaj identyfikator zdrowego wdrożenia do rollbacku prywatnie. Nie umieszczaj `.env`, kluczy ani `.vercel` w publicznym repozytorium.

## 5. Kontrola wdrożenia

```sh
BASE=https://your-mail-project.vercel.app
curl -fsS "$BASE/"
curl -fsS "$BASE/.well-known/oauth-protected-resource/mcp-mail"
curl -i "$BASE/mcp-mail"
```

Oczekuj wersji `1.0.0`, trybu read-only, metadanych z własnym originem i odmowy nieuwierzytelnionego MCP (401). Chroniony Preview może zwrócić najpierw autoryzację Vercela; nie wyłączaj jej dla wygody. Otwórz własny `/panel`, zaloguj się owner key i bridge tokenem tylko na tej domenie. Sprawdź IMAP i Redis. Nie wysyłaj kluczy do ChatGPT.

## 6. ChatGPT

W przeglądarce wybierz Plugins → + → Add custom MCP server, jeżeli opcja jest dostępna. Wprowadź nazwę i `https://your-mail-project.vercel.app/mcp-mail`, wybierz OAuth, przeczytaj ostrzeżenie i utwórz prywatny plugin. Przejdź autoryzację na własnej domenie. Callback używany przez implementację: `https://chatgpt.com/connector_platform_oauth_redirect`. Nie udostępniaj pluginu ani kluczy. Sprawdź katalog narzędzi; backend ma 19, klient może prezentować mniej. Jeśli platforma blokuje funkcję, zatrzymaj się, nie obchodź ograniczenia.

W nowym czacie wybierz plugin i wywołaj `connection_test`, `backend_connection_test`, `list_folders`, `list_recent_messages` z limitem 1. Przy wyłączonym SMTP oczekuj diagnostyki odczytu; brak pełnych testów wysyłki jest prawidłowy. Utwórz syntetyczny wątek według TESTING.md. Korzystaj z UID, folderu i UIDVALIDITY z bieżących wyników, nie zgaduj ich.

## 7. Opcjonalna wysyłka

Dopiero po akceptacji odczytu możesz włączyć `WP_OWNER_APPROVED_SEND_ENABLED=true` i ręcznie wdrożyć konfigurację. `WP_SEND_ENABLED` pozostaje false. Zaloguj się do własnego panelu, przygotuj syntetyczną wiadomość do kontrolowanego adresu, zweryfikuj dokładnych odbiorców (w tym CC/BCC), temat, treść, pliki i SHA-256. Otwórz osobiście oryginalny link zatwierdzenia w ciągu 300 sekund. Karta może się sama zamknąć po sukcesie; nie jest to gwarantowane. Sprawdź `file_send_status`, Sent oraz odbiór i SHA-256. Nie ponawiaj automatycznie przy niepewnym stanie. RC7-002 pozostaje otwarty; szczegóły w raporcie.

## 8. Bezpieczna aktualizacja

Zobacz [UPGRADE.md](UPGRADE.md). Nie zmieniaj rutynowo sekretów ani originu i nie usuwaj działającego połączenia. Przy błędach: [TROUBLESHOOTING.md](TROUBLESHOOTING.md). Informacje o wydaniu i przyszłych publikacjach: [RELEASE_PUBLICATION.md](RELEASE_PUBLICATION.md).

Kliknięcie linku bezpośredniej wysyłki w uwierzytelnionej przeglądarce jest zatwierdzeniem i może natychmiast wysłać wiadomość. Nie otwieraj go wyłącznie w celu podglądu.
