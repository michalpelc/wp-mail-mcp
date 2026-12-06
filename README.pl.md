# WP Mail MCP

Prywatna integracja Poczty WP z kompatybilnym klientem MCP. Python/FastAPI, Vercel i Upstash Redis; jedna skrzynka i jeden właściciel na instancję. Kod projektu na licencji MIT.

**WP Mail MCP 1.0.0 – pierwsze stabilne wydanie, opublikowane 6 grudnia 2026 r.** Produkcja autora działa na wersji 1.0.0. Zatwierdzanie wysyłki wymaga przeglądarki; natywna autoryzacja w czacie nie należy do zakresu projektu. Zobacz [opis niezawodności](docs/RELIABILITY.md).

[**Wydanie stabilne v1.0.0**](https://github.com/michalpelc/wp-mail-mcp/releases/tag/v1.0.0) · [Kod źródłowy ZIP](https://github.com/michalpelc/wp-mail-mcp/releases/download/v1.0.0/WP-Mail-1.0.0.zip) · [SHA-256](https://github.com/michalpelc/wp-mail-mcp/releases/download/v1.0.0/WP-Mail-1.0.0.zip.sha256)

[English](README.md) · [Instalacja PL](docs/INSTALL.pl.md) · [Instalacja EN](docs/INSTALL.md) · [Architektura](docs/ARCHITECTURE.md) · [Bezpieczeństwo](SECURITY.md) · [Rozwiązywanie problemów](docs/TROUBLESHOOTING.md) · [Wyniki testów](TEST_REPORT.md)

[Przykłady użycia](docs/USAGE.md) · [**Wizualny przewodnik po ChatGPT (EN)**](docs/CHATGPT_EXAMPLES.md)

## Zobacz, jak korzystać z pluginu

![Ilustracyjny przykład odczytu poczty w ChatGPT](docs/images/chatgpt/01-inbox.svg)

*Przykład demonstracyjny z syntetycznymi danymi, nie zrzut rzeczywistej rozmowy.* [Siedem anglojęzycznych scenariuszy z ilustracjami i gotowymi promptami](docs/CHATGPT_EXAMPLES.md).

## Funkcje

- Odczyt i wyszukiwanie poczty, paginacja, wątki, odczyt grupowy, bez oznaczania jako przeczytane w przewidzianych ścieżkach odczytu.
- Metadane, SHA-256, chronione pobieranie plików, odczyt obsługiwanych PDF, dokumentów Office, obrazów i ZIP, także wybranych szyfrowanych formatów. Obowiązują limity parserów; skan PDF może nie mieć warstwy tekstowej.
- Przygotowanie wiadomości i załączników WP lub z klienta. Wysyłka wyłącznie po świadomym zatwierdzeniu przez właściciela. Status SMTP, kopia Sent i faktyczne dostarczenie to osobne kontrole.
- OAuth PKCE, rotacja grantów, dedykowany Redis, podpisane odwołania, blokady ponownego użycia. Brak narzędzi kasowania poczty.

## Zanim rozpoczniesz

Istniejąca instalacja na ChatGPT Plus działała w testach. Nowa instalacja na dowolnym koncie Plus nie jest jednak gwarantowana przez aktualną dokumentację OpenAI. Sprawdź dostępność oficjalnej opcji dodania własnego MCP, zanim utworzysz zasoby. Jeśli jej nie ma, zatrzymaj instalację. Projekt nie wymaga Sites, droższego abonamentu ani dodatkowych płatnych usług; nie obchodzi ograniczeń platformy. Vercel Hobby jest przeznaczony do użytku osobistego i niekomercyjnego, Upstash Free ma limity. Szczegóły: [zgodność platform](docs/PLATFORM.md).

## Instalacja i testy

Postępuj według [pełnej instrukcji PL](docs/INSTALL.pl.md). Używaj oddzielnej skrzynki i bazy, własnych kluczy oraz stabilnego HTTPS. Zacznij od wyłączonej wysyłki. Testy lokalne uruchamiaj na Pythonie 3.12 bez produkcyjnych sekretów; `python scripts/check_runtime.py` sprawdza 34 piny, a `python -m pytest -q` uruchamia testy. Do testów Lua i przeglądarkowego JS mogą być potrzebne Lua i Node.js. Pominięte testy nie są zaliczone. Zobacz [procedurę testową](docs/TESTING.md) i [aktualizację/rollback](docs/UPGRADE.md).

## Status wydania

Opublikowana wersja 1.0.0 przeszła **547/547 testów** na Pythonie 3.12.16, 34/34 przypiętych zależności, bez błędów i pominięć. Skan OSV z 6 grudnia 2026 r. nie zwrócił dopasowań dla 34 wersji. Na produkcji potwierdzono 19/19 narzędzi MCP, 14/14 grup diagnostycznych oraz uwierzytelnienie SMTP i NOOP. Na równoważnym funkcjonalnie kandydacie .4 rzeczywista wysyłka zwykłej wiadomości została zaakceptowana przez SMTP, a odczyt Sent potwierdził jedną kopię. Odbioru tej wiadomości nie sprawdzono niezależnie. Dowody wysyłki załączników pochodzą z wcześniejszych testów (.2 WP, .3 pliki klienta i tryb mieszany).

Właściciel zaakceptował pozostałe ryzyka: brak niezależnego pentestu i instalacji na koncie innego użytkownika oraz nieustaloną pierwotną przyczynę wcześniejszych błędów autoryzacji i HTTP 502. Produkcja korzysta z GitHuba (`main`, katalog `src`) i jednego aktywnego pluginu tego projektu, bez obowiązkowego Cleanroom ani własnego CI/CD. Dokumentacja na main może być nowsza niż niezmienne wydanie oznaczone tagiem. Do odtwarzalnej instalacji użyj zweryfikowanej paczki wydania. Zobacz [raport](TEST_REPORT.md), [zmiany](CHANGELOG.md), [licencję](LICENSE) i [procedurę publikacji](docs/RELEASE_PUBLICATION.md). Projekt nie jest oficjalnym produktem WP ani OpenAI.
