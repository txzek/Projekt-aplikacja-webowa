# Menadżer wydatków firmy

## Autorzy
Tomasz Kornaś
Bartłomiej Leś

## Cel aplikacji

Aplikacja umożliwia zarządzanie wydatkami firmy. Pracownicy dodają wydatki, a administrator je kontroluje i zatwierdza.

## Planowane funkcje
- Rejestracja i logowanie.
- Dodawanie, edytowanie i usuwanie wydatków.
- Oznaczanie wydatków jako rozliczone; rozliczonych wydatków nie można edytować.
- Zatwierdzanie wydatków przez administratora.
- Statystyki i wykresy wydatków.
- Kontrola budżetu firmy.

## Technologie i dane
- PHP 8
- SQLite przez PDO
- HTML i CSS

## Zagrożenia i zabezpieczenia
- Dostęp do cudzych wydatków – kontrola uprawnień.
- Nieprawidłowe dane – walidacja po stronie serwera.
- Nieuprawniony dostęp do panelu admina – system ról.
- Ataki XSS – bezpieczne wyświetlanie danych.
- Kradzież haseł – haszowanie haseł.

## Plan pracy
1. Przygotowanie projektu i repozytorium.
2. Stworzenie interfejsu HTML i CSS.
3. Przygotowanie backendu PHP i bazy danych SQLite.
4. Dodanie funkcji wydatków i logowania.
5. Implementacja zabezpieczeń i testowanie.
6. Podział obowiązków
7. Tomasz Kornaś – frontend i wygląd aplikacji.
8. Bartłomiej Leś – backend, baza danych i zabezpieczenia.
