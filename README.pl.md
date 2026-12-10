<p align="center">
  <img src=".github/assets/banner.png" alt="leakguard: nic tajnego nie trafia do F12. Prawdziwy wynik: strażnik blokuje zapis klucza OpenAI w kodzie, a skan przykładowego sklepu kończy się FAIL z 8 krytycznymi problemami." width="100%">
</p>

<p align="center">
  <a href="https://github.com/LUTEKal/leakguard/actions/workflows/test.yml"><img src="https://github.com/LUTEKal/leakguard/actions/workflows/test.yml/badge.svg" alt="testy"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="licencja MIT"></a>
  <img src="https://img.shields.io/badge/node-%E2%89%A520-339933" alt="Node >= 20">
  <img src="https://img.shields.io/badge/dependencies-0-brightgreen" alt="zero zależności">
  <img src="https://img.shields.io/badge/Claude%20Code-plugin-D97757" alt="plugin do Claude Code">
</p>

<p align="center">
  <a href="README.md">English</a> · <b>Polski</b>
</p>

# leakguard — DevTools & Leak Guard for Claude Code

**AI buduje stronę, a leakguard nie dopuszcza, żeby klucze API i dane klientów trafiły do
przeglądarki, i to zanim plik w ogóle zostanie zapisany.**

Agenci AI dobrze piszą SQL i escapują HTML. Za to regularnie zostawiają rzeczy, które ktoś z
otwartym DevTools (F12) znajdzie w pięć minut:

- klucz OpenAI albo Gemini w kodzie JavaScript strony (`VITE_…`, `NEXT_PUBLIC_…`);
- tabele Supabase bez RLS albo klucz `service_role` w przeglądarce;
- reguły Firebase `allow read, write: if true`;
- `/api/orders/1043`, który zwraca **cudze** zamówienie z imieniem i e-mailem;
- API wysyłające całe rekordy (`password_hash`, telefon, adres) do strony, która pokazuje tylko imię;
- JWT podpisane `supersecretkey`, ceny brane z przeglądarki, `.env` i `.claude/settings.local.json`
  wysłane na GitHuba.

**leakguard** sprawia, że Claude Code unika tych błędów przy budowie, **blokuje** najgorsze hookami,
zanim plik zostanie zapisany, a gdy strona już działa, **atakuje ją jak zwykły użytkownik**: zakłada
dwa konta-kanarki i naprawdę próbuje odczytać i zmienić dane drugiego klienta, przez API i w
prawdziwej przeglądarce.

## Szybki skan (bez instalacji)

Sprawdź dowolny projekt strony od razu, bez instalowania czegokolwiek (Node 20+):

```bash
npx github:LUTEKal/leakguard scan
```

Skanuje bieżący folder (albo `scan ./moja-strona`) i kończy się podsumowaniem PASS/FAIL. Z
`--fix-prompt` dostajesz gotowy prompt do wklejenia agentowi AI, który mówi mu, jak naprawić każde
znalezisko. Kod wyjścia: 2 = krytyczne, 1 = wysokie, 0 = nic powyżej średnich, więc działa też w CI.

## Instalacja w Claude Code

Wklej w Claude Code:

```
/plugin marketplace add LUTEKal/leakguard
/plugin install leakguard@leakguard
```

Potem zacznij nową sesję. To wszystko: bez pakietów npm, bez kluczy API, bez konfiguracji.

Możesz też wkleić w Claude Code link `https://github.com/LUTEKal/leakguard` i napisać
*„zainstaluj to”*. Instrukcja dla Claude jest [w angielskim README](README.md#for-claude-code-how-to-install-this-repository).

**Bez systemu pluginów** (zapasowo):

```bash
git clone https://github.com/LUTEKal/leakguard.git
node leakguard/install.mjs              # sam skill
node leakguard/install.mjs --with-hook  # skill + oba hooki (najpierw robi kopię ~/.claude/settings.json)
```

Usuwanie: `node leakguard/install.mjs --uninstall`, a dla pluginu
`/plugin uninstall leakguard@leakguard`.

**Masz f12-proof?** To stara nazwa tego projektu. Wpisz `/plugin uninstall f12-proof@f12-proof`,
a potem zainstaluj leakguard jak wyżej. Instalator zapasowy sam usuwa stary folder skilla
`f12-proof` i przenosi jego hooki na leakguard.

## Jak to działa

| | Kiedy | Co robi |
|---|---|---|
| 📘 **Zasady** | gdy Claude buduje | Sekrety tylko na serwerze, sprawdzanie dostępu do każdego rekordu, minimalne odpowiedzi API, RLS i reguły Firebase, ceny liczone na serwerze, CSRF, CORS, nagłówki, limity zapytań, SSRF, higiena repozytorium, z gotowymi wzorcami kodu dla Next.js, Vite, Supabase, Firebase, Express i PHP. |
| 🛑 **Secret Guard** (hook) | przed każdym zapisem i poleceniem | Blokuje zapis *zanim* coś się stanie: klucz w kodzie przeglądarki albo w `.env.example`, sekret z prefiksem `VITE_`/`NEXT_PUBLIC_`, sekrety `'keyboard cat'` i `\|\| 'fallback'`, klucze wpisane w polecenia terminala, `git add .` z `.env` albo plikiem `.har`, `npm publish` z `.env` albo `.claude/`. |
| 🔍 **Scan Gate** (hook) | gdy Claude mówi „gotowe” | Skanuje pliki zmienione w tej sesji. Znalezisko CRITICAL albo HIGH odsyła Claude do poprawki (albo do wyjaśnienia fałszywego alarmu). Blokuje najwyżej dwa razy dla tego samego problemu, potem tylko ostrzega, więc nigdy się nie zapętla. Stare problemy w nieruszanych plikach nie blokują. |
| 🕵️ **Test wycieku z kanarkami** | gdy strona działa i się zgodzisz | Zakłada dwa konta-kanarki (A i B) z fałszywymi danymi i próbuje dostać dane B bez logowania i jako A: kod JS i source mapy, odsłonięte pliki, powtarzanie zapytań API (IDOR), Supabase/Firebase z publicznym kluczem, słabe JWT i `alg: none`, CORS, limit prób logowania. |
| 🌐 **Prawdziwa przeglądarka** | część testu wycieku | Twój Chrome albo Edge bez okna, z pustym tymczasowym profilem: loguje się jako A, otwiera strony i sprawdza każdą odpowiedź, ramkę WebSocket, klucz localStorage i ciasteczko, a także tokeny i e-maile wysyłane do firm zewnętrznych. Albo czyta plik HAR wyeksportowany z DevTools. |
| ✍️ **Testy zapisu** | tylko na życzenie, lokalnie albo na stagingu | Czy A zmieni albo usunie rekordy B? Nada sobie `role: "admin"`? Zamówi −1 sztuk? Zapłaci 0,01 za produkt za 39,00? Czy ochrona CSRF działa? |

## Co zobaczysz

Skaner na typowym sklepie zbudowanym przez AI w Vite + Supabase + Express (prawdziwy wynik, skrócony;
skaner pisze po angielsku):

```
$ npx github:LUTEKal/leakguard scan my-shop --fix-prompt
files scanned: 13; client build output: dist
critical 8 | high 9 | medium 4 | low 0

[CRITICAL] VITE_OPENAI_API_KEY is a secret but its prefix VITE_ bundles it into the browser JS
  at: .env:1
  evidence: VITE_OPENAI_API_KEY=sk-pro...2Q (56 chars)
  fix: Rename without VITE_ and use it only in server code (API route / function). If this value was ever deployed, rotate it.
[CRITICAL] JWT verification accepts alg "none"
  at: server/index.js:5
  evidence: algorithms: ['HS256', 'none']
  fix: Allow only the algorithm you sign with, e.g. ['HS256'].
[HIGH] Public JSON file with personal data (2 records; fields: last_name, email, phone)
  at: public/customers.json
  fix: Move it out of the public folder and serve it through an authorized API.
...

╭────────────────────────────────────────────────────────────────────────╮
│ leakguard scan · my-shop · 13 files                                    │
│ FAIL   critical 8 · high 9 · medium 4 · low 0                          │
├────────────────────────────────────────────────────────────────────────┤
│ CRITICAL  VITE_OPENAI_API_KEY is a secret but its prefix VITE_ bundle… │
│           .env:1                                                       │
│ CRITICAL  VITE_SUPABASE_SERVICE_ROLE_KEY is a secret but its prefix V… │
│           .env:3                                                       │
│ CRITICAL  OpenAI-style secret key (sk-...) in files the browser downl… │
│           dist/assets/index.js:1                                       │
│ CRITICAL  Firebase rules allow access to everyone (if true)            │
│           firestore.rules:5                                            │
│ … and 17 more above                                                    │
├────────────────────────────────────────────────────────────────────────┤
│ Fix CRITICAL and HIGH first. The fix prompt for your AI is below.      │
╰────────────────────────────────────────────────────────────────────────╯

───── leakguard fix prompt: copy everything between the lines into your AI agent ─────
Fix the security problems that leakguard (a static scan) found in this project ("my-shop").
...
```

Klucze, tokeny i dane osobowe są maskowane w każdym wyniku, raporcie i prompcie naprawczym, a
ramka podsumowania pokazuje tylko nazwę folderu, nigdy pełną ścieżkę, więc można bezpiecznie
zrobić zrzut ekranu. W całości widać tylko Twoje własne wartości-kanarki.

Gdy strona działa, Claude proponuje test wycieku i kończy raportem: co wyciekło, kto mógł to
zdobyć (każdy czy każdy zalogowany), zamaskowany dowód i poprawka.

## Zasady w Cursor, Codex i Windsurf

Te same twarde zasady, które dostaje Claude Code, dla innych edytorów AI:

```bash
npx github:LUTEKal/leakguard export-rules --cursor     # .cursor/rules/leakguard.mdc
npx github:LUTEKal/leakguard export-rules --codex      # AGENTS.md (OpenAI Codex i inni agenci)
npx github:LUTEKal/leakguard export-rules --windsurf   # .windsurfrules
npx github:LUTEKal/leakguard export-rules --all        # wszystkie trzy
```

W `AGENTS.md` i `.windsurfrules` zapisuje tylko oznaczoną sekcję leakguard i zostawia resztę pliku.
Uruchom ponownie, żeby zaktualizować. `--stdout` wypisuje zasady zamiast zapisywać pliki.

## Czy to bezpieczne?

- **Tylko Twoje strony.** Sonda sama z siebie działa tylko na `localhost`, `127.0.0.1`,
  `*.localhost` i `*.test`. Każdy inny adres wymaga `--confirm-owner`, który Claude dodaje dopiero,
  gdy potwierdzisz na czacie, że strona jest Twoja.
- **Domyślnie tylko odczyt.** GET/HEAD/OPTIONS, jedno zapytanie naraz. Nigdy nie otwiera linków,
  które mogą coś zmienić (`/logout`, `/delete`, `/pay`, …). Opcjonalny test limitu logowania
  wysyła najwyżej 20 zapytań.
- **Testy zapisu tylko na życzenie.** Wymagają `--write-tests` i osobnej zgody, ruszają tylko
  testowe rekordy z konfiguracji, omijają ścieżki płatności, wysyłają najwyżej 40 zapytań, a poza
  komputerem lokalnym wymagają też `--confirm-staging`. Nigdy na produkcji.
- **Przeglądarka nie ma dostępu do Twoich danych.** Pusty tymczasowy profil: żadnych Twoich haseł
  ani ciasteczek. Otwiera tylko linki i formularz logowania z konfiguracji.
- **Nic wrażliwego w wynikach.** Klucze, tokeny, ciasteczka i dane osobowe są maskowane. Pliki HAR
  zawierają ciasteczka sesji: trzymaj je w `.leakguard/` (jest w `.gitignore`) i usuń po teście;
  Secret Guard blokuje ich commit.
- **Hooki nie blokują przy własnym błędzie.** Jeśli hook sam się wysypie, Twoja praca idzie dalej.
  Wyłączenie na sesję: `LEAKGUARD_GUARD=off` (oba) albo `LEAKGUARD_GATE=off` (tylko skan na koniec).

## FAQ

**Czy zużywa dużo tokenów?**
Około 200 tokenów na rozmowę za opis skilla. Zasady (około 2 tys. tokenów) ładują się tylko przy
pracy nad stroną. Hooki to zwykłe skrypty Node: nie kosztują tokenów, chyba że coś zablokują.
Najdroższy jest test wycieku, a ten rusza tylko po Twojej zgodzie.

**Czy spowalnia Claude?**
Nie zauważalnie. Każdy hook to krótki skrypt Node, który działa ułamek sekundy; skan na koniec
patrzy tylko na pliki zmienione w sesji.

**Czy przeszkadza poza projektami stron?**
Rzadko. Strażnik reaguje tylko na sekrety i pliki stron, więc w grze czy aplikacji desktopowej
zwykle go nie zauważysz.

**Czy działa na Windows, macOS i Linuksie?**
Tak. Hooki obejmują `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `Bash` i `PowerShell`, a CI
uruchamia pełne testy na wszystkich trzech systemach.

**Czy wysyła gdzieś mój kod?**
Nie. Wszystko działa lokalnie na standardowej bibliotece Node: bez zależności, bez telemetrii, bez
zapytań do API. Test wycieku łączy się tylko ze stroną, którą wskażesz.

**Czy to dowód, że strona jest bezpieczna?**
Nie. To minimum, a nie certyfikat: sprawdzanie wzorców coś przeoczy, a czysty wynik znaczy „nic
nie znaleziono w sprawdzonych miejscach”. Przy prawdziwych pieniądzach i wrażliwych danych uruchom
też `/security-review` i zamów profesjonalny test.

**Czym to się różni od checklisty albo gitleaks?**
Checklistę Claude może zapomnieć. Skanery sekretów łapią klucze dopiero po commicie. leakguard
blokuje zapis, zanim do niego dojdzie, nie pozwala Claude skończyć z krytycznym problemem, a potem
naprawdę próbuje dostać dane innego klienta, tak jak ciekawski użytkownik.

**Nie używam Claude Code. Przyda mi się?**
Tak: `npx github:LUTEKal/leakguard scan` działa na każdym projekcie, a `export-rules` daje te same
zasady Cursorowi, Codexowi i Windsurfowi. Hooki i prowadzony test wycieku działają w Claude Code.

**Dlaczego wcześniej nazywał się f12-proof?**
To była pierwsza nazwa. Ten sam projekt i ten sam autor; nowa nazwa lepiej mówi, co robi.

## Wiersz poleceń

```bash
npx github:LUTEKal/leakguard scan ./moja-strona --fix-prompt
npx github:LUTEKal/leakguard probe --base http://localhost:3000 --config .leakguard/probe.json
npx github:LUTEKal/leakguard probe --config .leakguard/probe.json --write-tests
npx github:LUTEKal/leakguard browser-check --config .leakguard/probe.json
npx github:LUTEKal/leakguard browser-check --har nagranie.har --config .leakguard/probe.json
npx github:LUTEKal/leakguard export-rules --all
```

Z klonu repozytorium to samo robi `node cli/leakguard.mjs <polecenie>`. `leakguard <polecenie> --help`
pokazuje opcje. Format konfiguracji i pełna procedura testu są w
[leak-test.md](skills/leakguard/references/leak-test.md) (po angielsku).

## Rozwój

```bash
node tests/run-tests.mjs          # podatna i bezpieczna aplikacja demo w folderze tymczasowym, 200+ testów, około minuty
node tests/run-tests.mjs --keep   # zostawia wygenerowane aplikacje do obejrzenia
```

Testy prawdziwej przeglądarki są pomijane, gdy nie ma Chrome ani Edge. Fałszywe sekrety w testach
powstają w trakcie działania, więc w repozytorium nie ma ciągów wyglądających jak klucze. CI
uruchamia testy na Linuksie i Windows z Node 20 i 22 oraz na macOS z Node 22, i skanuje to
repozytorium jego własnym skanerem.

Fałszywy alarm albo przeoczony wyciek? [Zgłoś problem](https://github.com/LUTEKal/leakguard/issues/new/choose)
(tylko z zamiennikami, nigdy z prawdziwymi kluczami ani danymi klientów). Luka w samym leakguard?
Zgłoś ją prywatnie, zobacz [SECURITY.md](SECURITY.md).

## Skąd ten projekt

Każda zasada pochodzi z publicznych opisów wycieków w aplikacjach budowanych przez agentów AI:
klucze w kodzie frontendu, `service_role` Supabase w przeglądarce, otwarte reguły Firebase,
`settings.local.json` na GitHubie i w npm, IDOR między rolami, słabe sekrety JWT i limity zapytań do
obejścia. Źródła są w [sources.md](skills/leakguard/references/sources.md).

## Licencja

MIT, zobacz [LICENSE](LICENSE).
