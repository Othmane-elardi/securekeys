<?php
session_start();
require 'config.php';

if (!isset($_SESSION['id'])) {
    die("Accès non autorisé");
}

$user_id = $_SESSION['id'];
$key_ids = $_POST['key_ids'] ?? [];
$password = $_POST['export_password'];

// Récupération des clés
$stmt = $conn->prepare("SELECT * FROM keys_security WHERE id IN (".implode(',', array_fill(0, count($key_ids), '?')).")");
$stmt->bind_param(str_repeat('i', count($key_ids)), ...$key_ids);
$stmt->execute();
$keys = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);

// Création du contenu sécurisé
$exportData = [
    'version' => '1.0',
    'created' => date('c'),
    'keys' => $keys
];

// Chiffrement AES-256-GCM
$cipher = 'aes-256-gcm';
$iv = random_bytes(openssl_cipher_iv_length($cipher));
$key = hash_pbkdf2('sha256', $password, $iv, 10000, 32, true);
$encrypted = openssl_encrypt(
    json_encode($exportData), 
    $cipher, 
    $key, 
    OPENSSL_RAW_DATA, 
    $iv, 
    $tag
);

// Création du fichier
$fileContent = json_encode([
    'iv' => base64_encode($iv),
    'tag' => base64_encode($tag),
    'data' => base64_encode($encrypted)
]);

header('Content-Type: application/octet-stream');
header('Content-Disposition: attachment; filename="securekeys_export_'.date('Ymd-His').'.ske"');
echo $fileContent;