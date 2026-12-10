<p align="center">
  <img src=".github/assets/banner.png" alt="f12-proof: plugin do Claude Code, który nie pozwala stronom zbudowanym przez AI ujawniać kluczy API i danych klientów" width="100%">
</p>

<p align="center">
  <a href="README.md">English</a> · <b>Polski</b>
</p>

# f12-proof

**Claude Code buduje stronę, a nikt nie wyciągnie z niej pod F12 Twoich kluczy API ani danych klientów.**

Agenci AI dobrze piszą SQL i escapują HTML. Za to regularnie zostawiają rzeczy, które ktoś z
otwartym F12 znajdzie w pięć minut:

- klucz OpenAI albo Gemini w kodzie JavaScript strony (`VITE_…`, `NEXT_PUBLIC_…`);
- tabele Supabase bez RLS albo klucz `service_role` w przeglądarce;
- reguły Firebase `allow read, write: if true`;
- `/api/orders/1043`, który zwraca **cudze** zamówienie z imieniem i e-mailem;
- API wysyłające całe rekordy (`password_hash`, telefon, adres) do strony, która pokazuje tylko imię;
- JWT podpisane `supersecretkey`, ceny brane z przeglądarki, `.env` i `.claude/settings.local.json`
  wysłane na GitHuba.

**f12-proof** sprawia, że Claude Code unika tych błędów przy budowie, **blokuje** najgorsze hookami,
a gdy strona już działa, **atakuje ją jak zwykły użytkownik**: zakłada dwa konta-kanarki i naprawdę
próbuje odczytać i zmienić dane drugiego klienta, przez API i w prawdziwej przeglądarce.

## Instalacja

Wklej w Claude Code:

```
/plugin marketplace add LUTEKal/f12-proof
/plugin install f12-proof@f12-proof
```

Potem otwórz nową sesję. Bez paczek npm, bez kluczy API, bez konfiguracji.

Możesz też wkleić w Claude Code link `https://github.com/LUTEKal/f12-proof` i napisać
„zainstaluj”. Instrukcja dla Claude jest w [README po angielsku](README.md#for-claude-code-how-to-install-this-repository).

Bez systemu pluginów: `git clone https://github.com/LUTEKal/f12-proof.git`, potem
`node f12-proof/install.mjs` (sam skill) albo `node f12-proof/install.mjs --with-hook` (skill i oba
hooki; najpierw robi kopię `~/.claude/settings.json`). Odinstalowanie: `--uninstall` albo
`/plugin uninstall f12-proof@f12-proof`.

## Co robi

1. **Podczas budowy strony** Claude stosuje twarde zasady ([SKILL.md](skills/f12-proof/SKILL.md)):
   klucze płatnych API tylko na serwerze, kontrola dostępu do każdego rekordu, API wysyła tylko
   potrzebne pola, RLS i reguły Firebase, ceny liczone na serwerze, nagłówki, CSRF, CORS, limity
   logowania, porządek w `.gitignore`. Gotowe wzorce kodu są w
   [rules.md](skills/f12-proof/references/rules.md) i [stacks.md](skills/f12-proof/references/stacks.md)
   (Next.js, Vite, Supabase, Firebase, Express, PHP, strony statyczne).
2. **Hook `secret-guard`** blokuje zapis i polecenia, zanim szkoda się stanie: klucz API w kodzie
   frontendu albo w `.env.example`, sekret z prefiksem `VITE_` lub `NEXT_PUBLIC_`,
   `secret: 'keyboard cat'` i `process.env.X || 'fallback'`, klucz wpisany wprost w polecenie,
   `git add .` z `.env`, `npm publish` z `.env` albo `.claude/` w paczce.
3. **Hook `scan-gate`**: gdy Claude kończy pracę, skanuje pliki zmienione w tej sesji. Przy błędach
   krytycznych i wysokich każe Claude je poprawić albo wyjaśnić, czemu to fałszywy alarm. Robi to
   najwyżej dwa razy, potem tylko ostrzega Ciebie, więc nie zapętli rozmowy. Stare problemy w
   nieruszanych plikach nie blokują.
4. **Po zbudowaniu strony Claude proponuje test „zwykły użytkownik”**
   ([leak-test.md](skills/f12-proof/references/leak-test.md)):
   - zakłada dwa testowe konta z fałszywymi danymi („kanarkami”);
   - bez logowania i z konta A próbuje wyciągnąć dane konta B;
   - sprawdza, co widać w F12: kod JS, source mapy, odpowiedzi API, localStorage, ciasteczka;
   - sprawdza Supabase/Firebase z publicznym kluczem, IDOR, słabe JWT, CORS i limit logowania;
   - **w prawdziwej przeglądarce**: headless Chrome/Edge loguje się jako A, otwiera strony i
     sprawdza wszystko, co przeglądarka dostała, łącznie z danymi ładowanymi przez JavaScript.
     Albo czyta plik HAR wyeksportowany z F12;
   - **testy zapisu** (osobna zgoda, tylko lokalnie albo na stagingu): czy da się zmienić lub usunąć
     rekord B, dopisać sobie `role: "admin"`, zamówić −1 sztukę, podać własną cenę, czy działa CSRF.

   Wynikiem jest raport z poziomami ważności, dowodami (z zamaskowanymi danymi) i poprawkami.

## Bezpieczeństwo testu

- Test jest tylko do **własnych** stron. Sonda działa sama tylko na `localhost`, `127.0.0.1`,
  `*.localhost` i `*.test`. Inny adres wymaga `--confirm-owner`, a Claude doda tę flagę dopiero po
  Twoim potwierdzeniu w czacie, że to Twoja strona.
- Domyślnie sonda wysyła tylko żądania GET/HEAD/OPTIONS, po kolei. Test limitu logowania jest
  opcjonalny i to najwyżej 20 żądań. Sonda niczego nie usuwa i sama nie otwiera adresów, które mogą
  coś zmienić (`/logout`, `/delete`, `/pay` itp.).
- Testy zapisu zmieniają dane, więc wymagają flagi `--write-tests` i działają tylko na rekordach
  testowych wpisanych w konfiguracji (najwyżej 40 żądań). Poza `localhost` potrzebna jest jeszcze
  flaga `--confirm-staging`. Adresy płatności są pomijane. Nigdy na produkcji.
- Przeglądarka startuje z pustym, tymczasowym profilem (bez Twoich haseł i ciasteczek), tylko
  otwiera linki i wysyła formularz logowania z konfiguracji.
- Prawdziwe dane osobowe są maskowane (`j***@g***.com`). W całości wypisywane są tylko kanarki.
- To nie zastępuje profesjonalnego pentestu. Czysty wynik znaczy „w sprawdzonych miejscach nic nie
  znaleziono”.

## Wyłączenie hooków

Przed uruchomieniem Claude Code ustaw zmienną środowiskową `F12_PROOF_GUARD=off` (oba hooki) albo
`F12_PROOF_GATE=off` (tylko skan przy kończeniu). Przy własnym błędzie hooki nigdy nie blokują pracy.

## Licencja

MIT, zobacz [LICENSE](LICENSE).
