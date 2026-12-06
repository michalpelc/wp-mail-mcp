# WP Mail MCP

Prywatna integracja Poczty WP z kompatybilnym klientem MCP. Python/FastAPI, Vercel i Upstash Redis; jedna skrzynka i jeden właściciel na instancję. Kod projektu na licencji MIT.

**WP Mail MCP 1.0.0 – kod wydania stabilnego.** Podstawą jest zaakceptowany runtime .4; publikacja GitHub Release i weryfikacja wdrożenia to osobne czynności. Zatwierdzanie wysyłki wymaga przeglądarki; natywna autoryzacja w czacie nie należy do zakresu projektu. Zobacz [opis niezawodności](docs/RELIABILITY.md).

[English](README.md) · [Instalacja PL](docs/INSTALL.pl.md) · [Instalacja EN](docs/INSTALL.md) · [Architektura](docs/ARCHITECTURE.md) · [Bezpieczeństwo](SECURITY.md) · [Rozwiązywanie problemów](docs/TROUBLESHOOTING.md) · [Wyniki testów](TEST_REPORT.md)

[Przykłady użycia](docs/USAGE.md)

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

Rzeczywista wysyłka mieszana na `.3` zakończyła się powodzeniem; oba załączniki w Sent i INBOX mają zgodne SHA-256. Przyczyna wcześniejszych błędów RC7-002 nie została ustalona. Przejściowy HTTP 502 przy odczycie ustąpił. Skan OSV 34 przypiętych wersji z 2026-12-05 nie zwrócił dopasowań. Pełna regresja `.3` na Pythonie 3.12.16: 493/493, bez pominięć, 34/34 przypiętych zależności. Osobna wysyłka pliku ChatGPT i pobranie pliku na MacBooka zakończyły się powodzeniem; SHA-256 zgodne. Brak niezależnej instalacji przez inną osobę i pentestu. Historyczny prerelease .3 pozostaje dostępny. Wersja .4 przeszła 547/547 testów oraz zatwierdzoną przez właściciela wysyłkę SMTP z kopią Sent na produkcji 6 grudnia 2026 r. Właściciel zaakceptował opisane ryzyka; nie wykonano niezależnego pentestu ani instalacji przez innego użytkownika. Autor korzysta z istniejącej produkcji połączonej z GitHubem (`main`, katalog `src`), bez obowiązkowego etapu Cleanroom i bez własnego procesu CI/CD. Zobacz [raport](TEST_REPORT.md), [zmiany](CHANGELOG.md), [licencję](LICENSE) i [procedurę publikacji](docs/RELEASE_PUBLICATION.md). Projekt nie jest oficjalnym produktem WP ani OpenAI.
