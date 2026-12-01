<?php
declare(strict_types=1);

$isHttps = isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
session_set_cookie_params([
    'httponly' => true,
    'secure' => $isHttps,
    'samesite' => 'Lax',
]);
session_start();

header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: same-origin');
header("Content-Security-Policy: default-src 'self'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'");

$dataDirectory = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'data';
if (!is_dir($dataDirectory) && !mkdir($dataDirectory, 0700, true) && !is_dir($dataDirectory)) {
    throw new RuntimeException('Nie można utworzyć katalogu na bazę danych.');
}

$db = new PDO('sqlite:' . $dataDirectory . DIRECTORY_SEPARATOR . 'expenses.sqlite');
$db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
$db->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
$db->exec('PRAGMA foreign_keys = ON');
$db->exec(
    'CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )'
);
$db->exec(
    'CREATE TABLE IF NOT EXISTS expenses (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        description TEXT NOT NULL,
        amount_cents INTEGER NOT NULL CHECK (amount_cents > 0),
        spent_on TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )'
);
$expenseColumns = $db->query('PRAGMA table_info(expenses)')->fetchAll(PDO::FETCH_COLUMN, 1);
if (!in_array('is_reimbursed', $expenseColumns, true)) {
    $db->exec(
        'ALTER TABLE expenses
         ADD COLUMN is_reimbursed INTEGER NOT NULL DEFAULT 0 CHECK (is_reimbursed IN (0, 1))'
    );
}

function h(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function postString(string $key): string
{
    $value = $_POST[$key] ?? '';
    return is_string($value) ? $value : '';
}

/**
 * @return array{error: string|null, amountCents: int|null}
 */
function validateExpenseInput(string $description, string $amount, string $spentOn): array
{
    if ($description === '' || mb_strlen($description) > 200) {
        return ['error' => 'Opis jest wymagany i może mieć maksymalnie 200 znaków.', 'amountCents' => null];
    }

    if (!preg_match('/^\d{1,8}(?:[.,]\d{1,2})?$/D', $amount)) {
        return ['error' => 'Podaj kwotę większą od 0, maksymalnie 99 999 999,99.', 'amountCents' => null];
    }

    if (!preg_match('/^\d{4}-\d{2}-\d{2}$/D', $spentOn)
        || !checkdate((int) substr($spentOn, 5, 2), (int) substr($spentOn, 8, 2), (int) substr($spentOn, 0, 4))) {
        return ['error' => 'Podaj prawidłową datę wydatku.', 'amountCents' => null];
    }

    $normalizedAmount = str_replace(',', '.', $amount);
    [$whole, $fraction] = array_pad(explode('.', $normalizedAmount, 2), 2, '0');
    $amountCents = ((int) $whole * 100) + (int) str_pad($fraction, 2, '0');
    if ($amountCents < 1) {
        return ['error' => 'Kwota musi być większa od 0.', 'amountCents' => null];
    }

    return ['error' => null, 'amountCents' => $amountCents];
}

function csrfToken(): string
{
    if (!isset($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }

    return $_SESSION['csrf_token'];
}

function verifyCsrfToken(): bool
{
    $submittedToken = $_POST['csrf_token'] ?? '';
    return is_string($submittedToken)
        && isset($_SESSION['csrf_token'])
        && hash_equals($_SESSION['csrf_token'], $submittedToken);
}

function redirect(string $location = 'index.php'): never
{
    header('Location: ' . $location, true, 303);
    exit;
}

function setFlash(string $message, string $type = 'success'): void
{
    $_SESSION['flash'] = ['message' => $message, 'type' => $type];
}
