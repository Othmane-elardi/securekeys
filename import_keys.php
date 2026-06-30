<?php
session_start();
require 'config.php';

if (!isset($_SESSION['id'])) {
    die("Accès non autorisé");
}

try {
    $fileContent = json_decode(file_get_contents($_FILES['key_file']['tmp_name']), true);
    $password = $_POST['import_password'];
    
    // Déchiffrement
    $cipher = 'aes-256-gcm';
    $key = hash_pbkdf2('sha256', $password, base64_decode($fileContent['iv']), 10000, 32, true);
    $data = openssl_decrypt(
        base64_decode($fileContent['data']),
        $cipher,
        $key,
        OPENSSL_RAW_DATA,
        base64_decode($fileContent['iv']),
        base64_decode($fileContent['tag'])
    );
    
    if (!$data) throw new Exception("Déchiffrement échoué - mot de passe incorrect");
    
    $importData = json_decode($data, true);
    
    // Insertion des clés
    foreach ($importData['keys'] as $key) {
        $stmt = $conn->prepare("INSERT INTO keys_security 
            (user_id, key_type, key_value, iv, private_key, public_key, expires_at, is_active, strength)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)");
        $stmt->bind_param("isssssssi",
            $_SESSION['id'],
            $key['key_type'],
            $key['key_value'],
            $key['iv'],
            $key['private_key'],
            $key['public_key'],
            $key['expires_at'],
            $key['is_active'],
            $key['strength']
        );
        $stmt->execute();
    }
    
    $_SESSION['toast'] = ['type' => 'success', 'message' => count($importData['keys']).' clés importées avec succès'];
} catch (Exception $e) {
    $_SESSION['toast'] = ['type' => 'error', 'message' => 'Erreur d\'importation : '.$e->getMessage()];
}

header("Location: dashboard.php");