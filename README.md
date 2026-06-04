# E2E Messenger

Prosty komunikator z szyfrowaniem end-to-end (ECDH P-256 + AES-256-GCM).
Serwer to czysty relay — nigdy nie widzi tekstu jawnego ani kluczy prywatnych.

## Uruchomienie

```bash
npm install
npm start
# → http://localhost:3000
```

## Jak przetestować w dwóch kartach

1. Otwórz **http://localhost:3000** w jednej karcie przeglądarki.
2. Otwórz **http://localhost:3000** w drugiej karcie (lub innym oknie).
3. W **obu** kartach wpisz identyczny kod pokoju (np. `test123`) i kliknij **Connect**.
4. Po chwili w nagłówku pojawi się status **"Secure session established"**
   oraz **Safety #** — te same pierwsze 10 znaków w obu kartach.
5. Pisz wiadomości — docierają w obie strony w postaci zaszyfrowanej.

## Weryfikacja (opcjonalna)

Dodaj do `server.js` przed `peer.send(out)`:

```js
console.log('[relay]', out);
```

W logach zobaczysz wyłącznie obiekty z polami `iv` i `ct` w base64 — nigdy tekst jawny.

## Architektura kryptograficzna

| Krok | Algorytm |
|------|----------|
| Wymiana kluczy | ECDH P-256 (klucz publiczny: format `raw`, base64) |
| Derywacja klucza | ECDH → `deriveBits(256)` → HKDF-SHA-256 (info: `e2e-messenger-v1`) |
| Szyfrowanie wiadomości | AES-256-GCM, losowy IV 12 B per wiadomość |
| Safety number | SHA-256(sort([pubA, pubB]).join('')) → base64[0:10] |

Klucz prywatny **nigdy nie opuszcza przeglądarki**.
