<?php
/**
 * Charge les variables d'environnement depuis le fichier .env
 * Usage : require 'env_loader.php'; puis getenv('DB_HOST')
 */
function loadEnv($path) {
    if (!file_exists($path)) {
        die("Fichier .env introuvable. Copiez .env.example vers .env et remplissez vos valeurs.");
    }

    $lines = file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    foreach ($lines as $line) {
        if (str_starts_with(trim($line), '#')) continue;
        if (strpos($line, '=') === false) continue;

        list($name, $value) = explode('=', $line, 2);
        $name = trim($name);
        $value = trim($value);

        if (!array_key_exists($name, $_SERVER) && !array_key_exists($name, $_ENV)) {
            putenv("$name=$value");
            $_ENV[$name] = $value;
            $_SERVER[$name] = $value;
        }
    }
}

loadEnv(__DIR__ . '/.env');
