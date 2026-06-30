<?php

require 'config.php';
require 'send_mailer.php';

// Remplacer la requête existante par :
$stmt = $conn->prepare("UPDATE keys_security 
                      SET is_active = 0 
                      WHERE expires_at IS NOT NULL 
                      AND expires_at < NOW() 
                      AND is_active = 1");
$stmt->execute();  
if ($conn->affected_rows > 0) {
    error_log("[".date('Y-m-d H:i:s')."] Key Expiration: ".$conn->affected_rows." clés désactivées");
}

function getLocationFromIP($ip) {
    if (in_array($ip, ['::1', '127.0.0.1'])) {
        return 'Localhost';
    }
    
    $details = @json_decode(file_get_contents("http://ipapi.co/{$ip}/json/"));
    if ($details && !isset($details->error)) {
        return ($details->city ?? '') . ', ' . ($details->country_name ?? '');
    }
    
    return 'Localisation inconnue';
}

function generateAESKey($length = 256, $includeIV = false, $base64 = false) {
    $validLengths = [128, 192, 256];
    if (!in_array($length, $validLengths)) {
        throw new Exception("Longueur AES invalide");
    }

    $key = openssl_random_pseudo_bytes($length / 8);
    $iv = $includeIV ? openssl_random_pseudo_bytes(16) : null;

    if ($base64) {
        $key = base64_encode($key);
        if ($iv) $iv = base64_encode($iv);
    } else {
        $key = bin2hex($key);
        if ($iv) $iv = bin2hex($iv);
    }

    return ['key' => $key, 'iv' => $iv];
}

function generateRSAKeyPair($keyLength = 2048) {
    $config = [
        "config" => 'C:\xampp\apache\conf\openssl.cnf',
        "digest_alg" => "sha512",
        "private_key_bits" => $keyLength,
        "private_key_type" => OPENSSL_KEYTYPE_RSA,
    ];

    $keyPair = openssl_pkey_new($config);
    if (!$keyPair) {
        throw new Exception("Erreur RSA: " . openssl_error_string());
    }

    openssl_pkey_export($keyPair, $privateKey, null, $config);
    $publicKey = openssl_pkey_get_details($keyPair)['key'];

    return ['private' => $privateKey, 'public' => $publicKey];
}

function generateAPIKey($length = 64) {
    if ($length < 32 || $length > 128) {
        throw new Exception("Longueur de clé API invalide (32-128 caractères)");
    }
    
    $chars = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-';
    $key = '';
    for ($i = 0; $i < $length; $i++) {
        $key .= $chars[random_int(0, strlen($chars) - 1)];
    }
    
    return ['key' => $key];
}

function generateECDSAKeyPair($curve = 'prime256v1') {
    $config = [
        "config" => 'C:\xampp\apache\conf\openssl.cnf',
        "private_key_type" => OPENSSL_KEYTYPE_EC,
        "curve_name" => $curve
    ];

    $keyPair = openssl_pkey_new($config);
    if (!$keyPair) {
        throw new Exception("Erreur ECDSA: " . openssl_error_string());
    }

    openssl_pkey_export($keyPair, $privateKey, null, $config);
    $publicKey = openssl_pkey_get_details($keyPair)['key'];

    return ['private' => $privateKey, 'public' => $publicKey];
}

// ==============================================
// FONCTIONS UTILITAIRES
// ==============================================

function analyzeKeyStrength($keyType, $keyContent, $keyLength = null) {
    $strength = 0;
    
    if($keyType === 'aes') {
        $keyLength = strlen($keyContent) * 4; // Convertir la longueur hexadécimale en bits
        switch(true) {
            case $keyLength >= 256: $strength = 100; break;
            case $keyLength >= 192: $strength = 85; break;
            default: $strength = 70;
        }
    }
    elseif($keyType === 'rsa') {
        $details = openssl_pkey_get_details(openssl_pkey_get_private($keyContent));
        $modulusLength = strlen($details['rsa']['n']) * 8;
        
        if($modulusLength >= 4096) $strength = 100;
        elseif($modulusLength >= 3072) $strength = 90;
        elseif($modulusLength >= 2048) $strength = 80;
        else $strength = 50;
    }
    elseif($keyType === 'api') {
        $length = strlen($keyContent);
        if($length >= 64) $strength = 90;
        elseif($length >= 48) $strength = 80;
        else $strength = 70;
    }
    elseif($keyType === 'ecdsa') {
        $details = openssl_pkey_get_details(openssl_pkey_get_private($keyContent));
        $curveName = $details['ec']['curve_name'];
        
        if($curveName === 'secp521r1') $strength = 100;
        elseif($curveName === 'secp384r1') $strength = 95;
        elseif($curveName === 'prime256v1') $strength = 90;
        else $strength = 80;
    }
    
    return [
        'score' => $strength,
        'level' => match(true) {
            $strength >= 90 => ['label' => 'Très Fort', 'color' => 'bg-green-500'],
            $strength >= 75 => ['label' => 'Fort', 'color' => 'bg-blue-500'],
            $strength >= 50 => ['label' => 'Moyen', 'color' => 'bg-yellow-500'],
            default => ['label' => 'Faible', 'color' => 'bg-red-500']
        }
    ];
}
function getExpiringKeysCount($conn, $user_id) {
    try {
        $stmt = $conn->prepare("SELECT COUNT(*) AS count FROM keys_security 
                               WHERE user_id = ? 
                               AND expires_at BETWEEN NOW() AND DATE_ADD(NOW(), INTERVAL 7 DAY)
                               AND is_active = 1");
        $stmt->bind_param("i", $user_id);
        $stmt->execute();
        $result = $stmt->get_result()->fetch_assoc();
        return $result['count'] ?? 0;
    } catch (Exception $e) {
        error_log("Erreur getExpiringKeysCount: " . $e->getMessage());
        return 0;
    }
}

function getKeyStatistics($conn, $user_id) {
    $stats = [
        'types' => [],
        'status' => []
    ];

    // Statistiques par type de clé
    $query = "SELECT key_type, COUNT(*) as count FROM keys_security WHERE user_id = ? GROUP BY key_type";
    $stmt = $conn->prepare($query);
    $stmt->bind_param("i", $user_id);
    $stmt->execute();
    $result = $stmt->get_result();
    
    while ($row = $result->fetch_assoc()) {
        $stats['types'][$row['key_type']] = $row['count'];
    }

    // Statistiques par statut
    $query = "SELECT 
                SUM(is_active = 1 AND (expires_at IS NULL OR expires_at > NOW())) as active,
                SUM(is_active = 0 OR (expires_at IS NOT NULL AND expires_at <= NOW())) as inactive,
                SUM(expires_at IS NOT NULL AND expires_at > NOW() AND expires_at < DATE_ADD(NOW(), INTERVAL 7 DAY)) as expiring_soon
              FROM keys_security WHERE user_id = ?";
    $stmt = $conn->prepare($query);
    $stmt->bind_param("i", $user_id);
    $stmt->execute();
    $result = $stmt->get_result();
    $row = $result->fetch_assoc();
    
    $stats['status'] = [
        'active' => $row['active'] ?? 0,
        'inactive' => $row['inactive'] ?? 0,
        'expiring_soon' => $row['expiring_soon'] ?? 0
    ];

    return $stats;
}

function getLastActivity($conn, $user_id) {
    try {
        $stmt = $conn->prepare("SELECT MAX(created_at) as last_active FROM keys_security WHERE user_id = ?");
        $stmt->bind_param("i", $user_id);
        $stmt->execute();
        $result = $stmt->get_result()->fetch_assoc();
        
        if (!empty($result['last_active'])) {
            return date('d/m/Y H:i', strtotime($result['last_active']));
        }
        
        $check = $conn->query("SHOW COLUMNS FROM users LIKE 'last_login'");
        if ($check->num_rows > 0) {
            $stmt = $conn->prepare("SELECT last_login FROM users WHERE id = ?");
            $stmt->bind_param("i", $user_id);
            $stmt->execute();
            $result = $stmt->get_result()->fetch_assoc();
            return $result['last_login'] ? date('d/m/Y H:i', strtotime($result['last_login'])) : 'Jamais';
        }
        
        return 'Inconnue';
    } catch (Exception $e) {
        error_log("Erreur getLastActivity: " . $e->getMessage());
        return 'Erreur';
    }
}

// ==============================================
// LOGIQUE PRINCIPALE
// ==============================================

if (!isset($_SESSION['id'])) {
    header("Location: login.php");
    exit();
}

$user_id = filter_var($_SESSION['id'], FILTER_VALIDATE_INT);
if (!$user_id) die("ID utilisateur invalide");

$allowed_orders = [
    'created_at_desc' => 'created_at DESC',
    'created_at_asc' => 'created_at ASC',
    'key_type_asc' => 'key_type ASC',
    'expires_at_asc' => 'expires_at ASC',
    'expires_at_desc' => 'expires_at DESC'
];

// 2. RÉCUPÉRATION ET VALIDATION DU TRI
$default_sort = 'created_at_desc';
$sort_key = $_GET['sort'] ?? $default_sort;
$order = $allowed_orders[$sort_key] ?? $allowed_orders[$default_sort];

// 3. PAGINATION SÉCURISÉE
$page = max(1, (int)($_GET['page'] ?? 1));
$limit = 10;
$offset = ($page - 1) * $limit;

// 4. REQUÊTE PRÉPARÉE AVEC TRI
$query = "SELECT SQL_CALC_FOUND_ROWS * FROM keys_security 
          WHERE user_id = ? 
          ORDER BY $order 
          LIMIT ? OFFSET ?";

$stmt = $conn->prepare($query);
if (!$stmt) {
    error_log("Erreur de préparation SQL: " . $conn->error);
    die("Une erreur est survenue lors du chargement des clés");
}

$stmt->bind_param("iii", $user_id, $limit, $offset);
$stmt->execute();
$keysResult = $stmt->get_result();
$totalRows = $conn->query("SELECT FOUND_ROWS()")->fetch_row()[0];
$totalPages = ceil($totalRows / $limit);
$stmt->close();

$stmt = $conn->prepare("SELECT fullname, email, created_at FROM users WHERE id = ?");
$stmt->bind_param("i", $user_id);
$stmt->execute();
$user = $stmt->get_result()->fetch_assoc();
$stmt->close();

$keyStats = getKeyStatistics($conn, $user_id);

if (!$user) die("Utilisateur non trouvé");

// Gestion de la génération de clés
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['generateKey'])) {
    $keyType = $_POST['keyType'] ?? '';
    $expiry_days = (int)($_POST['expiry_days'] ?? 30);
    $expires_at = ($expiry_days > 0) ? date('Y-m-d H:i:s', strtotime("+$expiry_days days")) : NULL;
    
    try {
        if ($keyType === 'aes') {
            $keyLength = (int)($_POST['keyLength'] ?? 256);
            $includeIV = isset($_POST['includeIV']);
            $base64 = isset($_POST['base64']);
            
            $aesKey = generateAESKey($keyLength, $includeIV, $base64);
            
            $stmt = $conn->prepare("INSERT INTO keys_security (user_id, key_type, key_value, iv, expires_at, strength) 
                                  VALUES (?, ?, ?, ?, ?, ?)");
            $strength = analyzeKeyStrength('aes', $aesKey['key'], $keyLength);
            $stmt->bind_param("issssi", $user_id, $keyType, $aesKey['key'], $aesKey['iv'], $expires_at, $strength['score']);
            
            if ($stmt->execute()) {
                $expiration = $expires_at ? date('d/m/Y H:i', strtotime($expires_at)) : "Aucune expiration";
                $subject = "Nouvelle clé AES générée";
                $body = "Bonjour " . htmlspecialchars($fullname) . ",<br><br>"
                      .  "Une nouvelle clé AES a été générée :<br><br>"
                      . "<strong>Clé :</strong> " . htmlspecialchars($aesKey['key']) . "<br>"
                      . ($includeIV ? "<strong>IV :</strong> " . htmlspecialchars($aesKey['iv']) . "<br>" : "")
                      . "<strong>Expiration :</strong> " . $expiration;
                
                sendEmail($user['email'], $subject, $body);
                
                $_SESSION['toast'] = ['type' => 'success', 'message' => 'Clé AES générée avec succès'];
                header("Location: dashboard.php");
                exit();
            }
        } 
        elseif ($keyType === 'rsa') {
            $keyLength = in_array($_POST['rsaKeyLength'], [2048, 4096]) ? (int)$_POST['rsaKeyLength'] : 2048;
            
            $rsaKeys = generateRSAKeyPair($keyLength);
            $strength = analyzeKeyStrength('rsa', $rsaKeys['private'], $keyLength);
            
            $stmt = $conn->prepare("INSERT INTO keys_security (user_id, key_type, private_key, public_key, expires_at, strength) 
                                  VALUES (?, ?, ?, ?, ?, ?)");
            $stmt->bind_param("issssi", $user_id, $keyType, $rsaKeys['private'], $rsaKeys['public'], $expires_at, $strength['score']);
            
            if ($stmt->execute()) {
                $expiration = $expires_at ? date('d/m/Y H:i', strtotime($expires_at)) : "Aucune expiration";
                $subject = "Nouvelle paire de clés RSA générée";
                $body = "Bonjour " . htmlspecialchars($fullname) . ",<br><br>"
                      . "Nouvelle paire de clés RSA générée :<br><br>"
                      . "<strong>Publique :</strong><br><pre>" . htmlspecialchars($rsaKeys['public']) . "</pre><br>"
                      . "<strong>Privée :</strong><br><pre>" . htmlspecialchars($rsaKeys['private']) . "</pre><br>"
                      . "<strong>Expiration :</strong> " . $expiration;
                
                sendEmail($user['email'], $subject, $body);
                
                $_SESSION['toast'] = ['type' => 'success', 'message' => 'Paire de clés RSA générée avec succès'];
                header("Location: dashboard.php");
                exit();
            }
        }
        elseif ($keyType === 'api') {
            $keyLength = in_array((int)($_POST['apiKeyLength'] ?? 64), [32, 48, 64, 80, 96, 112, 128]) ? 
                        (int)$_POST['apiKeyLength'] : 64;
            
            $apiKey = generateAPIKey($keyLength);
            $strength = analyzeKeyStrength('api', $apiKey['key']);
            
            $stmt = $conn->prepare("INSERT INTO keys_security (user_id, key_type, key_value, expires_at, strength) 
                                  VALUES (?, ?, ?, ?, ?)");
            $stmt->bind_param("isssi", $user_id, $keyType, $apiKey['key'], $expires_at, $strength['score']);
            
            if ($stmt->execute()) {
                $expiration = $expires_at ? date('d/m/Y H:i', strtotime($expires_at)) : "Aucune expiration";
                $subject = "Nouvelle clé API générée";
                $body = "Bonjour " . htmlspecialchars($fullname) . ",<br><br>"
                      . "Nouvelle clé API générée :<br><br>"
                      . "<strong>Clé :</strong> " . htmlspecialchars($apiKey['key']) . "<br>"
                      . "<strong>Expiration :</strong> " . $expiration;
                
                sendEmail($user['email'], $subject, $body);
                
                $_SESSION['toast'] = ['type' => 'success', 'message' => 'Clé API générée avec succès'];
                header("Location: dashboard.php");
                exit();
            }
        }
        elseif ($keyType === 'ecdsa') {
            $curve = in_array($_POST['ecdsaCurve'], ['prime256v1', 'secp384r1', 'secp521r1']) ? 
                    $_POST['ecdsaCurve'] : 'prime256v1';
            
            $ecdsaKeys = generateECDSAKeyPair($curve);
            $strength = analyzeKeyStrength('ecdsa', $ecdsaKeys['private']);
            
            $stmt = $conn->prepare("INSERT INTO keys_security (user_id, key_type, private_key, public_key, expires_at, strength) 
                                  VALUES (?, ?, ?, ?, ?, ?)");
            $stmt->bind_param("issssi", $user_id, $keyType, $ecdsaKeys['private'], $ecdsaKeys['public'], $expires_at, $strength['score']);
            
            if ($stmt->execute()) {
                $expiration = $expires_at ? date('d/m/Y H:i', strtotime($expires_at)) : "Aucune expiration";
                $subject = "Nouvelle paire de clés ECDSA générée";
                $body = "Bonjour " . htmlspecialchars($fullname) . ",<br><br>"
                      . "Nouvelle paire de clés ECDSA générée :<br><br>"
                      . "<strong>Publique :</strong><br><pre>" . htmlspecialchars($ecdsaKeys['public']) . "</pre><br>"
                      . "<strong>Privée :</strong><br><pre>" . htmlspecialchars($ecdsaKeys['private']) . "</pre><br>"
                      . "<strong>Expiration :</strong> " . $expiration;
                
                sendEmail($user['email'], $subject, $body);
                
                $_SESSION['toast'] = ['type' => 'success', 'message' => 'Paire de clés ECDSA générée avec succès'];
                header("Location: dashboard.php");
                exit();
            }
        }
        else {
            throw new Exception("Type de clé non reconnu");
        }
        
        header("Location: dashboard.php");
        exit();
        
    } catch (Exception $e) {
        $_SESSION['toast'] = ['type' => 'error', 'message' => $e->getMessage()];
        header("Location: dashboard.php");
        exit();
    }
}

// Statistiques
$stats = [
    'total_keys' => $totalRows,
    'expiring_soon' => getExpiringKeysCount($conn, $user_id),
    'last_active' => getLastActivity($conn, $user_id)
];
?>


<!DOCTYPE html>
<html lang="fr" data-theme="light">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SecureKeys - Dashboard</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0/css/all.min.css">
    <link href="https://cdn.jsdelivr.net/npm/tailwindcss@2.2.19/dist/tailwind.min.css" rel="stylesheet">
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <link rel="stylesheet" href="dashboard.css">
    <style>
        :root {
            --primary: #6366f1;
            --primary-hover: #4f46e5;
            --glass: rgba(255, 255, 255, 0.15);
            --shadow: 0 8px 32px rgba(0, 0, 0, 0.1);
        }

        .dashboard-page {
            display: grid;
            grid-template-columns: 280px 1fr;
            min-height: 100vh;
            background: linear-gradient(45deg, #8b5cf6, #3b82f6, #10b981);
            background-size: 400% 400%;
            animation: gradientBG 15s ease infinite;
        }

        @keyframes gradientBG {
            0% { background-position: 0% 50%; }
            50% { background-position: 100% 50%; }
            100% { background-position: 0% 50%; }
        }

        .sidebar {
            background: var(--glass);
            backdrop-filter: blur(12px);
            padding: 2rem 1.5rem;
            box-shadow: var(--shadow);
            z-index: 100;
        }

        .app-title {
            font-size: 2rem;
            background: linear-gradient(45deg, #fff, #e0e7ff);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }

        .nav-menu li {
            transition: all 0.3s;
        }

        .nav-menu li:hover {
            transform: translateX(5px);
        }

        .key-card {
            transition: all 0.3s;
        }

        .key-card:hover {
            transform: translateY(-3px);
            box-shadow: 0 10px 20px rgba(0,0,0,0.1);
        }

        .toast {
            animation: toastIn 0.3s, toastOut 0.3s 2.7s;
        }

        @keyframes toastIn {
            from { transform: translateY(20px); opacity: 0; }
            to { transform: translateY(0); opacity: 1; }
        }

        @keyframes toastOut {
            to { transform: translateY(20px); opacity: 0; }
        }
        .greeting-title {
    font-size: 2rem;
    color: #fff;
    margin-bottom: 1.5rem;
    background: linear-gradient(45deg, #fff, #e0e7ff);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    font-weight: 700;
}

.user-name {
    color: #4ade80; /* Couleur verte pour le nom */
    text-transform: capitalize; /* Première lettre en majuscule */
}
.key-value.expanded {
    max-height: none;
    overflow-y: auto;
}
.key-value {
    max-height: 200px;
    transition: max-height 0.3s ease;
}
.key-value.expanded {
    max-height: 500px;
}

:root {
    --primary: #6366f1;
    --primary-hover: #4f46e5;
    --text-primary: #0f172a;
    --text-secondary: #64748b;
    --background: #f8fafc;
    --card-bg: rgba(255, 255, 255, 0.9);
    --glass: rgba(255, 255, 255, 0.15);
    
    /* Dark mode variables */
    --dark-primary: #818cf8;
    --dark-text-primary: #f8fafc;
    --dark-text-secondary: #94a3b8;
    --dark-background: #0f172a;
    --dark-card-bg: rgba(15, 23, 42, 0.9);
    --dark-glass: rgba(15, 23, 42, 0.15);
}

[data-theme="dark"] {
    --primary: var(--dark-primary);
    --text-primary: var(--dark-text-primary);
    --text-secondary: var(--dark-text-secondary);
    --background: var(--dark-background);
    --card-bg: var(--dark-card-bg);
    --glass: var(--dark-glass);
    
    .greeting-title {
        background: linear-gradient(45deg, #c7d2fe, #818cf8);
        -webkit-background-clip: text;
    }
    
    .dashboard-page {
        background: linear-gradient(45deg, #1e293b, #0f172a, #1e3a8a);
    }
    
    .key-card,
    .content-section,
    .key-form {
        background: var(--card-bg);
        color: var(--dark-text-primary);
    }
    
    .text-gray-500 { color: var(--dark-text-secondary) !important; }
    .text-gray-700 { color: var(--dark-text-primary) !important; }
    .bg-white { background-color: var(--card-bg) !important; }
    
    .nav-menu li.active {
        background: rgba(129, 140, 248, 0.1);
    }
}

/* Adaptation du toast pour le dark mode */
[data-theme="dark"] #toast {
    background: rgba(15, 23, 42, 0.95);
    border: 1px solid rgba(255, 255, 255, 0.1);
}
/* Ajoutez ces règles pour améliorer la compatibilité */
.key-card pre {
    background: rgba(0, 0, 0, 0.05) !important;
    color: var(--text-primary);
}

[data-theme="dark"] .key-card pre {
    background: rgba(255, 255, 255, 0.05) !important;
}

table tbody tr {
    background: var(--card-bg);
}

table th {
    background: var(--background);
}
#themeToggle i {
    color: white;
}

[data-theme="dark"] input {
    background-color: black;
    color: white;
    border-color: gray;
}
[data-theme="dark"] option {
    background-color: black;
    color: white;
    border-color: gray;
}
[data-theme="dark"] select {
    background-color: black;
    color: white;
    border-color: gray;
}
.chart-container {
    position: relative;
    margin: auto;
    height: 270px;
    width: 100%;
}

canvas {
    max-width: 100%;
    height: auto !important;
}
.fa-redo-alt {
    transition: transform 0.3s ease;
}
.fa-redo-alt:hover {
    transform: rotate(-180deg);
}
    </style>
</head>
<body class="dashboard-page">
    <!-- Navigation -->
    <nav class="sidebar">
        <div class="brand-header mb-8">
            <a href="#" class="text-decoration-none"><h1 class="app-title font-bold">Secure<span class="font-light">Keys</span></h1></a>
        </div>
        
        <ul class="nav-menu space-y-2">
            <li class="active p-3 rounded-lg bg-white bg-opacity-10">
                <a href="#" onclick="event.preventDefault(); showSection('home')" class="flex items-center text-white">
                    <i class="fas fa-home mr-3"></i> Accueil
                </a>
            </li>
            <li class="p-3 rounded-lg hover:bg-white hover:bg-opacity-10">
                <a href="#" onclick="event.preventDefault(); showSection('key-generation')" class="flex items-center text-white">
                    <i class="fas fa-key mr-3"></i> Générer une clé
                </a>
            </li>
            <li class="p-3 rounded-lg hover:bg-white hover:bg-opacity-10">
                <a href="#" onclick="event.preventDefault(); showSection('my-keys')" class="flex items-center text-white">
                    <i class="fas fa-shield-alt mr-3"></i> Mes clés
                </a>
            </li>
            <li class="p-3 rounded-lg hover:bg-white hover:bg-opacity-10">
                <a href="#" onclick="event.preventDefault(); showSection('import-export')" class="flex items-center text-white">
                    <i class="fas fa-exchange-alt mr-3"></i> Import/Export
                </a>
            </li>
            <li class="p-3 rounded-lg hover:bg-white hover:bg-opacity-10">
                <a href="#" onclick="event.preventDefault(); showSection('security')" class="flex items-center text-white">
                    <i class="fas fa-lock mr-3"></i> Sécurité
                </a>
            </li>
            <li class="p-3 rounded-lg hover:bg-white hover:bg-opacity-10">
                <a href="#" onclick="event.preventDefault(); showSection('profile')" class="flex items-center text-white">
                    <i class="fas fa-user mr-3"></i> Profil
                </a>
            </li>
            <li class="p-3 rounded-lg hover:bg-white hover:bg-opacity-10">
                <a href="#" onclick="event.preventDefault(); logout()" class="flex items-center text-white">
                    <i class="fas fa-sign-out-alt mr-3"></i> Déconnexion
                </a>
            </li>
        </ul>
        <div class="theme-switcher mt-auto pt-8">
        <button id="themeToggle" class="w-full flex items-center justify-center space-x-2 p-3 rounded-lg bg-white bg-opacity-10 hover:bg-opacity-20 transition">
        <i class="fas fa-sun text-white"></i>
            <span class="text-white">Mode clair</span>
        </button>
        </div>
    </nav>
    

    <main class="main-content p-8 overflow-y-auto">
        <!-- Toast Notification -->
        <div id="toast" class="fixed top-4 right-4 z-50 hidden"></div>

        <!-- Section Accueil -->
        <section id="home" class="content-section active">
        <h1 class="greeting-title">Bonjour <span class="user-name"><?= htmlspecialchars($user['fullname']) ?></span></h1>
            <br><br><br><br>
            <div class="grid grid-cols-1 md:grid-cols-3 gap-6 mb-8">
                <div class="bg-white bg-opacity-90 p-6 rounded-xl shadow-lg">
                    <div class="flex items-center">
                        <div class="p-3 bg-blue-100 rounded-full mr-4">
                            <i class="fas fa-key text-blue-500"></i>
                        </div>
                        <div>
                            <p class="text-gray-500">Clés actives</p>
                            <h3 class="text-2xl font-bold"><?= $keyStats['status']['active'] ?></h3>
                        </div>
                    </div>
                </div>
                
                <div class="bg-white bg-opacity-90 p-6 rounded-xl shadow-lg">
                    <div class="flex items-center">
                        <div class="p-3 bg-yellow-100 rounded-full mr-4">
                            <i class="fas fa-clock text-yellow-500"></i>
                        </div>
                        <div>
                            <p class="text-gray-500">Expirent bientôt</p>
                            <h3 class="text-2xl font-bold"><?= $stats['expiring_soon'] ?></h3>
                        </div>
                    </div>
                </div>
                
                <div class="bg-white bg-opacity-90 p-6 rounded-xl shadow-lg">
                    <div class="flex items-center">
                        <div class="p-3 bg-green-100 rounded-full mr-4">
                            <i class="fas fa-calendar-check text-green-500"></i>
                        </div>
                        <div>
                            <p class="text-gray-500">Dernière activité</p>
                            <h3 class="text-2xl font-bold"><?= $stats['last_active'] ?></h3>
                        </div>
                    </div>
                </div>
            </div>
            <div class="grid grid-cols-1 md:grid-cols-2 gap-6 mb-8">
                <div class="bg-white bg-opacity-90 p-6 rounded-xl shadow-lg">
                    <div class="chart-container">
                        <h3 class="text-xl font-bold mb-4">Répartition par type de clé</h3>
                        <canvas id="keyTypeChart"></canvas>
                    </div>
                </div>
            
                <div class="bg-white bg-opacity-90 p-6 rounded-xl shadow-lg">
                    <div class="chart-container">
                        <h3 class="text-xl font-bold mb-4">État des clés</h3>
                        <canvas id="keyStatusChart"></canva>
                    </div>
                </div>
            </div>
            <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
                <div class="bg-white bg-opacity-90 p-6 rounded-xl shadow-lg">
                    <h3 class="text-xl font-bold mb-4">Actions rapides</h3>
                    <div class="grid grid-cols-2 gap-4">
                        <button onclick="showSection('key-generation')" class="bg-blue-500 hover:bg-blue-600 text-white py-3 px-4 rounded-lg flex items-center justify-center transition">
                            <i class="fas fa-key mr-2"></i> Nouvelle clé
                        </button>
                        <button onclick="showSection('security')" class="bg-purple-500 hover:bg-purple-600 text-white py-3 px-4 rounded-lg flex items-center justify-center transition">
                            <i class="fas fa-shield-alt mr-2"></i> Sécurité
                        </button>
                    </div>
                </div>
                
                <div class="bg-white bg-opacity-90 p-6 rounded-xl shadow-lg">
                    <h3 class="text-xl font-bold mb-4">Conseils de sécurité</h3>
                    <ul class="space-y-3">
                        <li class="flex items-start">
                            <i class="fas fa-check-circle text-green-500 mt-1 mr-2"></i>
                            <span>Changez vos clés tous les 30 jours</span>
                        </li>
                        <li class="flex items-start">
                            <i class="fas fa-check-circle text-green-500 mt-1 mr-2"></i>
                            <span>Activez l'authentification à deux facteurs</span>
                        </li>
                        <li class="flex items-start">
                            <i class="fas fa-check-circle text-green-500 mt-1 mr-2"></i>
                            <span>Ne partagez jamais vos clés privées</span>
                        </li>
                    </ul>
                </div>
            </div>
        </section>

        <!-- Section Génération de clés -->
        <section id="key-generation" class="content-section">
            <div class="flex justify-between items-center mb-8">
                <h2 class="text-3xl font-bold text-white">Générer une nouvelle clé</h2>
                <div class="flex space-x-2">
                <button id="aesTab" class="key-type-btn px-4 py-2 rounded-lg bg-white bg-opacity-20 text-white font-medium hover:bg-opacity-30">
                    AES
    </button>
    <button id="rsaTab" class="key-type-btn px-4 py-2 rounded-lg bg-white bg-opacity-20 text-white font-medium hover:bg-opacity-30">
        RSA
    </button>
    <button id="apiTab" class="key-type-btn px-4 py-2 rounded-lg bg-white bg-opacity-20 text-white font-medium hover:bg-opacity-30">
        API
    </button>
    <button id="ecdsaTab" class="key-type-btn px-4 py-2 rounded-lg bg-white bg-opacity-20 text-white font-medium hover:bg-opacity-30">
        ECDSA
    </button>
</div>
            </div>

            <form id="aesKeyForm" method="POST" class="key-form active bg-white bg-opacity-90 p-6 rounded-xl shadow-lg">
                <input type="hidden" name="keyType" value="aes">
                
                <div class="mb-6">
                    <h3 class="text-lg font-semibold mb-3">Longueur de clé</h3>
                    <div class="flex flex-wrap gap-4">
                        <label class="inline-flex items-center">
                            <input type="radio" name="keyLength" value="128" checked class="form-radio h-5 w-5 text-blue-500">
                            <span class="ml-2">128 bits</span>
                        </label>
                        <label class="inline-flex items-center">
                            <input type="radio" name="keyLength" value="192" class="form-radio h-5 w-5 text-blue-500">
                            <span class="ml-2">192 bits</span>
                        </label>
                        <label class="inline-flex items-center">
                            <input type="radio" name="keyLength" value="256" class="form-radio h-5 w-5 text-blue-500">
                            <span class="ml-2">256 bits</span>
                        </label>
                    </div>
                </div>
                
                <div class="mb-6">
                    <h3 class="text-lg font-semibold mb-3">Options avancées</h3>
                    <div class="space-y-2">
                        <label class="inline-flex items-center">
                            <input type="checkbox" name="includeIV" class="form-checkbox h-5 w-5 text-blue-500">
                            <span class="ml-2">Inclure un vecteur d'initialisation (IV)</span>
                        </label>
                        <label class="inline-flex items-center">
                            <input type="checkbox" name="base64" class="form-checkbox h-5 w-5 text-blue-500">
                            <span class="ml-2">Encoder en Base64</span>
                        </label>
                    </div>
                </div>
                
                <div class="mb-6">
                    <h3 class="text-lg font-semibold mb-3">Durée de validité</h3>
                    <select name="expiry_days" class="w-full px-3 py-2 border border-gray-300 rounded-md">
                        <option value="7">1 semaine</option>
                        <option value="30" selected>1 mois</option>
                        <option value="90">3 mois</option>
                        <option value="180">6 mois</option>
                        <option value="365">1 an</optio>
                        <option value="0">Pas d'expiration</option>
                    </select>
                </div>

                <button type="submit" name="generateKey" class="w-full bg-blue-500 hover:bg-blue-600 text-white font-bold py-3 px-4 rounded-lg transition flex items-center justify-center">
                    <i class="fas fa-bolt mr-2"></i> Générer la clé AES
                </button>
            </form>

            <form id="rsaKeyForm" method="POST" class="key-form hidden bg-white bg-opacity-90 p-6 rounded-xl shadow-lg mt-6">
                <input type="hidden" name="keyType" value="rsa">
                
                <div class="mb-6">
                    <h3 class="text-lg font-semibold mb-3">Longueur de la clé</h3>
                    <div class="flex flex-wrap gap-4">
                        <label class="inline-flex items-center">
                            <input type="radio" name="rsaKeyLength" value="2048" checked class="form-radio h-5 w-5 text-blue-500">
                            <span class="ml-2">2048 bits (recommandé)</span>
                        </label>
                        <label class="inline-flex items-center">
                            <input type="radio" name="rsaKeyLength" value="4096" class="form-radio h-5 w-5 text-blue-500">
                            <span class="ml-2">4096 bits (haute sécurité)</span>
                        </label>
                    </div>
                </div>
                
                <div class="mb-6">
                    <h3 class="text-lg font-semibold mb-3">Durée de validité</h3>
                    <select name="expiry_days" class="w-full px-3 py-2 border border-gray-300 rounded-md">
                        <option value="7">1 semaine</option>
                        <option value="30" selected>1 mois</option>
                        <option value="90">3 mois</option>
                        <option value="180">6 mois</option>
                        <option value="365">1 an</optio>
                        <option value="0">Pas d'expiration</option>
                    </select>
                </div>

                <button type="submit" name="generateKey" class="w-full bg-blue-500 hover:bg-blue-600 text-white font-bold py-3 px-4 rounded-lg transition flex items-center justify-center">
                    <i class="fas fa-bolt mr-2"></i> Générer la paire de clés RSA
                </button>
            </form>
            <form id="apiKeyForm" method="POST" class="key-form hidden bg-white bg-opacity-90 p-6 rounded-xl shadow-lg mt-6">
    <input type="hidden" name="keyType" value="api">
    
    <div class="mb-6">
        <h3 class="text-lg font-semibold mb-3">Longueur de la clé API</h3>
        <div class="flex flex-wrap gap-4">
            <label class="inline-flex items-center">
                <input type="radio" name="apiKeyLength" value="32" class="form-radio h-5 w-5 text-blue-500">
                <span class="ml-2">32 caractères</span>
            </label>
            <label class="inline-flex items-center">
                <input type="radio" name="apiKeyLength" value="48" class="form-radio h-5 w-5 text-blue-500">
                <span class="ml-2">48 caractères</span>
            </label>
            <label class="inline-flex items-center">
                <input type="radio" name="apiKeyLength" value="64" checked class="form-radio h-5 w-5 text-blue-500">
                <span class="ml-2">64 caractères (recommandé)</span>
            </label>
            <label class="inline-flex items-center">
                <input type="radio" name="apiKeyLength" value="128" class="form-radio h-5 w-5 text-blue-500">
                <span class="ml-2">128 caractères (max)</span>
            </label>
        </div>
    </div>
    
    <div class="mb-6">
        <h3 class="text-lg font-semibold mb-3">Durée de validité</h3>
        <select name="expiry_days" class="w-full px-3 py-2 border border-gray-300 rounded-md">
            <option value="7">1 semaine</option>
            <option value="30" selected>1 mois</option>
            <option value="90">3 mois</option>
            <option value="180">6 mois</option>
            <option value="365">1 an</option>
            <option value="0">Pas d'expiration</option>
        </select>
    </div>

    <button type="submit" name="generateKey" class="w-full bg-blue-500 hover:bg-blue-600 text-white font-bold py-3 px-4 rounded-lg transition flex items-center justify-center">
        <i class="fas fa-bolt mr-2"></i> Générer la clé API
    </button>
</form>

<form id="ecdsaKeyForm" method="POST" class="key-form hidden bg-white bg-opacity-90 p-6 rounded-xl shadow-lg mt-6">
    <input type="hidden" name="keyType" value="ecdsa">
    
    <div class="mb-6">
        <h3 class="text-lg font-semibold mb-3">Courbe elliptique</h3>
        <div class="flex flex-wrap gap-4">
            <label class="inline-flex items-center">
                <input type="radio" name="ecdsaCurve" value="prime256v1" checked class="form-radio h-5 w-5 text-blue-500">
                <span class="ml-2">prime256v1 (P-256)</span>
            </label>
            <label class="inline-flex items-center">
                <input type="radio" name="ecdsaCurve" value="secp384r1" class="form-radio h-5 w-5 text-blue-500">
                <span class="ml-2">secp384r1 (P-384)</span>
            </label>
            <label class="inline-flex items-center">
                <input type="radio" name="ecdsaCurve" value="secp521r1" class="form-radio h-5 w-5 text-blue-500">
                <span class="ml-2">secp521r1 (P-521)</span>
            </label>
        </div>
    </div>
    
    <div class="mb-6">
        <h3 class="text-lg font-semibold mb-3">Durée de validité</h3>
        <select name="expiry_days" class="w-full px-3 py-2 border border-gray-300 rounded-md">
            <option value="7">1 semaine</option>
            <option value="30" selected>1 mois</option>
            <option value="90">3 mois</option>
            <option value="180">6 mois</option>
            <option value="365">1 an</option>
            <option value="0">Pas d'expiration</option>
        </select>
    </div>

    <button type="submit" name="generateKey" class="w-full bg-blue-500 hover:bg-blue-600 text-white font-bold py-3 px-4 rounded-lg transition flex items-center justify-center">
        <i class="fas fa-bolt mr-2"></i> Générer la paire de clés ECDSA
    </button>
</form>
        </section>

        <!-- Section Mes Clés -->
        <section id="my-keys" class="content-section">
            <div class="flex justify-between items-center mb-8">
                <h2 class="text-3xl font-bold text-white">Mes clés</h2>
                <div class="relative">
                    <select id="sort-keys" class="appearance-none bg-white bg-opacity-90 border border-gray-300 rounded-lg pl-4 pr-8 py-2 focus:outline-none focus:ring-2 focus:ring-blue-500">
                        <option value="created_at_desc" <?= ($sort_key ?? '') === 'created_at_desc' ? 'selected' : '' ?>>Date récente</option>
                        <option value="created_at_asc" <?= ($sort_key ?? '') === 'created_at_asc' ? 'selected' : '' ?>>Date ancienne</option>
                        <option value="key_type_asc" <?= ($sort_key ?? '') === 'key_type_asc' ? 'selected' : '' ?>>Type de clé (A-Z)</option>
                        <option value="expires_at_asc" <?= ($sort_key ?? '') === 'expires_at_asc' ? 'selected' : '' ?>>Expiration (lointaine)</option>
                        <option value="expires_at_desc" <?= ($sort_key ?? '') === 'expires_at_desc' ? 'selected' : '' ?>>Expiration (proche)</option>
                    </select>
                    <div class="pointer-events-none absolute inset-y-0 right-0 flex items-center px-2 text-gray-700">
                        <i class="fas fa-chevron-down"></i>
                    </div>
                </div>
            </div>

            <div class="space-y-4">
                <?php if ($keysResult->num_rows > 0): ?>
                    <?php while ($key = $keysResult->fetch_assoc()): ?>
    <?php 
    $strength = analyzeKeyStrength(
        $key['key_type'],
        $key['key_type'] === 'rsa' || $key['key_type'] === 'ecdsa' ? $key['private_key'] : $key['key_value']
    );
    ?>
    
    <div class="key-card bg-white bg-opacity-90 rounded-xl shadow-md overflow-hidden transition">
        <div class="p-6">
            <div class="flex justify-between items-start mb-4">
                <div>
                    <span class="inline-block px-2 py-1 rounded-full text-xs <?= $strength['level']['color'] ?> text-white mb-2">
                        <?= $strength['level']['label'] ?>
                    </span>
                    
                    <span class="inline-block px-3 py-1 rounded-full text-xs font-semibold 
                        <?= $key['key_type'] === 'rsa' ? 'bg-purple-100 text-purple-800' : 
                           ($key['key_type'] === 'api' ? 'bg-indigo-100 text-indigo-800' : 
                           ($key['key_type'] === 'ecdsa' ? 'bg-teal-100 text-teal-800' : 'bg-blue-100 text-blue-800')) ?>">
                        <?= strtoupper($key['key_type']) ?>
                    </span>
                                        <span class="ml-2 text-sm text-gray-500">
                                            Créée le <?= date('d/m/Y H:i', strtotime($key['created_at'])) ?>
                                        </span>
                                        <div class="mt-2">
                                            <?php if ($key['expires_at']): ?>
                                                <?php 
                                                $expires_in = strtotime($key['expires_at']) - time();
                                                $days_left = floor($expires_in/(24*3600));
                                                ?>
                                                <span class="text-xs <?= 
                                                    ($expires_in <= 0) ? 'text-red-600' : 
                                                    (($days_left <= 7) ? 'text-yellow-600' : 'text-green-600') 
                                                    ?>">
                                                        <i class="fas fa-clock"></i>
                                                        <?= ($expires_in <= 0) ? 'Expirée' : "Expire dans $days_left jours" ?>
                                                </span>
                                            <?php else: ?>
                                                <span class="text-xs text-gray-500">
                                                    <i class="fas fa-infinity"></i> Pas d'expiration
                                                </span>
                                            <?php endif; ?>
                    
                                            <?php if (!$key['is_active']): ?>
                                                <span class="ml-2 text-xs text-red-600">
                                                    <i class="fas fa-ban"></i> Désactivée
                                                </span>
                                            <?php endif; ?>
                                        </div>
                                    </div>
                                    <div class="flex space-x-2">
    <?php if (!$key['is_active']): ?>
        <form method="POST" action="reactivate_key.php" class="inline">
            <input type="hidden" name="key_id" value="<?= $key['id'] ?>">
            <input type="hidden" name="csrf_token" value="<?= $_SESSION['csrf_token'] ?>">
            <button type="submit" 
                    class="p-2 rounded-full hover:bg-gray-100 bg-green-100"
                    title="Réactiver"
                    onclick="return confirm('Réactiver cette clé ?')">
                <i class="fas fa-redo-alt text-green-600"></i>
            </button>
        </form>
    <?php endif; ?>
    
    <button class="copy-btn p-2 rounded-full hover:bg-gray-100" 
            data-content="<?= htmlspecialchars($key['key_type'] === 'rsa' ? $key['public_key'] : $key['key_value']) ?>"
            title="Copier">
        <i class="far fa-copy text-gray-600"></i>
    </button>
    
    <form method="POST" action="delete_key.php" class="inline">
        <input type="hidden" name="key_id" value="<?= $key['id'] ?>">
        <input type="hidden" name="csrf_token" value="<?= $_SESSION['csrf_token'] ?>">
        <button type="submit" name="delete_key" class="p-2 rounded-full hover:bg-gray-100" title="Supprimer"
                onclick="return confirm('Êtes-vous sûr de vouloir supprimer cette clé ?')">
            <i class="far fa-trash-alt text-red-500"></i>
        </button>
    </form>
</div>
                                </div>

                                <?php if ($key['key_type'] === 'rsa' || $key['key_type'] === 'ecdsa'): ?>
                                    <div class="mb-4">
                    <h4 class="font-semibold mb-2">Clé publique</h4>
                    <div class="relative">
                        <pre class="key-value bg-gray-100 p-3 rounded-lg text-sm overflow-x-auto" 
                             data-full-key="<?= htmlspecialchars($key['public_key']) ?>">
                            <?= htmlspecialchars(substr($key['public_key'], 0, 100)) ?>...
                        </pre>
                        <button class="toggle-key-btn absolute bottom-2 right-2 bg-white px-2 py-1 rounded text-xs border border-gray-300 hover:bg-gray-50">
                            Voir plus
                        </button>
                    </div>
                </div>
                <div>
                    <h4 class="font-semibold mb-2">Clé privée</h4>
                    <div class="relative">
                        <pre class="key-value bg-gray-100 p-3 rounded-lg text-sm overflow-x-auto" 
                             data-full-key="<?= htmlspecialchars($key['private_key']) ?>">
                            <?= htmlspecialchars(substr($key['private_key'], 0, 100)) ?>...
                        </pre>
                        <button class="toggle-key-btn absolute bottom-2 right-2 bg-white px-2 py-1 rounded text-xs border border-gray-300 hover:bg-gray-50">
                            Voir plus
                        </button>
                    </div>
                </div>
            <?php else: ?>
                <div class="mb-4">
                    <h4 class="font-semibold mb-2">Clé</h4>
                    <pre class="key-value bg-gray-100 p-3 rounded-lg text-sm overflow-x-auto"><?= htmlspecialchars($key['key_value']) ?></pre>
                </div>
                <?php if ($key['iv']): ?>
                    <div>
                        <h4 class="font-semibold mb-2">Vecteur d'initialisation (IV)</h4>
                        <pre class="key-value bg-gray-100 p-3 rounded-lg text-sm overflow-x-auto"><?= htmlspecialchars($key['iv']) ?></pre>
                    </div>
                <?php endif; ?>
            <?php endif; ?>
        </div>
    </div>
<?php endwhile; ?>

                    <!-- Pagination -->
                    <?php if ($totalPages > 1): ?>
                        <div class="flex justify-center mt-8">
                            <nav class="inline-flex rounded-md shadow">
                            <?php if ($page > 1): ?>
                                <a href="?page=<?= $page - 1 ?>&sort=<?= $sort_key ?>&section=my-keys" class="px-3 py-2 rounded-l-md border border-gray-300 bg-white text-gray-500 hover:bg-gray-50">
                                    <i class="fas fa-chevron-left"></i>
                                </a>
                            <?php endif; ?>

                            <?php for ($i = 1; $i <= $totalPages; $i++): ?>
                                <a href="?page=<?= $i ?>&sort=<?= $sort_key ?>&section=my-keys" class="<?= $i === $page ? 'bg-blue-50 border-blue-500 text-blue-600' : 'bg-white border-gray-300 text-gray-500' ?> border-t border-b px-4 py-2 hover:bg-gray-50">
                                    <?= $i ?>
                                </a>
                    <?php endfor; ?>

                    <?php if ($page < $totalPages): ?>
                        <a href="?page=<?= $page + 1 ?>&sort=<?= $sort_key ?>&section=my-keys" class="px-3 py-2 rounded-r-md border border-gray-300 bg-white text-gray-500 hover:bg-gray-50">
                            <i class="fas fa-chevron-right"></i>
                        </a>
                    <?php endif; ?>
                            </nav>
                        </div>
                    <?php endif; ?>
                <?php else: ?>
                    <div class="bg-white bg-opacity-90 rounded-xl shadow-md p-8 text-center">
                        <i class="fas fa-key text-4xl text-gray-400 mb-4"></i>
                        <h3 class="text-xl font-semibold text-gray-700 mb-2">Aucune clé trouvée</h3>
                        <p class="text-gray-500 mb-4">Vous n'avez pas encore généré de clés de sécurité.</p>
                        <button onclick="showSection('key-generation')" class="bg-blue-500 hover:bg-blue-600 text-white font-medium py-2 px-4 rounded-lg transition">
                            Générer une clé
                        </button>
                    </div>
                <?php endif; ?>
            </div>
        </section>
         
        <!-- Section Import/Export -->
<section id="import-export" class="content-section">
    <h2 class="text-3xl font-bold text-white mb-8">Gestion des clés</h2>
    
    <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div class="bg-white bg-opacity-90 p-6 rounded-xl shadow-lg">
            <h3 class="text-xl font-semibold mb-4"><i class="fas fa-file-export mr-2"></i>Exporter des clés</h3>
            <form method="post" action="export_keys.php">
                <div class="mb-4">
                    <label class="block text-sm font-medium mb-2">Sélectionner les clés</label>
                    <select name="key_ids[]" multiple class="w-full border rounded-lg p-2 h-40">
                        <?php 
                        $stmt = $conn->prepare("SELECT id, key_type, created_at FROM keys_security WHERE user_id = ?");
                        $stmt->bind_param("i", $user_id);
                        $stmt->execute();
                        $result = $stmt->get_result();
                        while($key = $result->fetch_assoc()) {
                            echo "<option value='{$key['id']}'>[{$key['key_type']}] ".date('d/m/Y', strtotime($key['created_at']))."</option>";
                        }
                        ?>
                    </select>
                </div>
                <div class="mb-4">
                    <label class="block text-sm font-medium mb-2">Mot de passe</label>
                    <input type="password" name="export_password" required class="w-full border rounded-lg p-2">
                </div>
                <button type="submit" class="bg-blue-500 text-white px-4 py-2 rounded-lg hover:bg-blue-600">
                    <i class="fas fa-download mr-2"></i> Exporter
                </button>
            </form>
        </div>

        <div class="bg-white bg-opacity-90 p-6 rounded-xl shadow-lg">
            <h3 class="text-xl font-semibold mb-4"><i class="fas fa-file-import mr-2"></i>Importer des clés</h3>
            <form method="post" action="import_keys.php" enctype="multipart/form-data">
                <div class="mb-4">
                    <label class="block text-sm font-medium mb-2">Fichier (.ske)</label>
                    <input type="file" name="key_file" accept=".ske" required class="w-full border rounded-lg p-2">
                </div>
                <div class="mb-4">
                    <label class="block text-sm font-medium mb-2">Mot de passe</label>
                    <input type="password" name="import_password" required class="w-full border rounded-lg p-2">
                </div>
                <button type="submit" class="bg-green-500 text-white px-4 py-2 rounded-lg hover:bg-green-600">
                    <i class="fas fa-upload mr-2"></i> Importer
                </button>
            </form>
        </div>
    </div>
</section>
        <!-- Section Sécurité -->
        <section id="security" class="content-section">
            <h2 class="text-3xl font-bold text-white mb-8">Sécurité du compte</h2>
            
            <div class="bg-white bg-opacity-90 rounded-xl shadow-md overflow-hidden mb-6">
                <div class="p-6 border-b border-gray-200">
                    <h3 class="text-xl font-semibold flex items-center">
                        <i class="fas fa-shield-alt text-blue-500 mr-3"></i>
                        Authentification à deux facteurs (2FA)
                    </h3>
                </div>
                <div class="p-6">
                    <div class="flex justify-between items-center">
                        <div>
                            <p class="text-gray-600 mb-2">Améliorez la sécurité de votre compte en activant l'authentification à deux facteurs.</p>
                            <span class="inline-block px-2 py-1 rounded text-xs font-semibold bg-yellow-100 text-yellow-800">
                                Non activé
                            </span>
                        </div>
                        <button class="bg-blue-500 hover:bg-blue-600 text-white font-medium py-2 px-4 rounded-lg transition">
                            Activer le 2FA
                        </button>
                    </div>
                </div>
            </div>
            
            <div class="bg-white bg-opacity-90 rounded-xl shadow-md overflow-hidden">
                <div class="p-6 border-b border-gray-200">
                    <h3 class="text-xl font-semibold flex items-center">
                        <i class="fas fa-history text-blue-500 mr-3"></i>
                        Historique de connexion
                    </h3>
                </div>
                <div class="p-6">
                    <div class="overflow-x-auto">
            <table class="min-w-full divide-y divide-gray-200">
                <thead class="bg-gray-50">
                <tr>
                    <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">Date</th>
                    <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">Adresse IP</th>
                    <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">Localisation</th>
                    <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">Appareil</th>
                </tr>
                </thead>
                <tbody class="bg-white divide-y divide-gray-200">
                    <?php
                        $stmt = $conn->prepare("SELECT login_time, ip_address FROM login_history 
                              WHERE user_id = ? ORDER BY login_time DESC");
                        $stmt->bind_param("i", $_SESSION['id']);
                        $stmt->execute();
                        $result = $stmt->get_result();
        
                        if ($result->num_rows > 0) {
                        while ($row = $result->fetch_assoc()) {
                        echo '
                        <tr>
                        <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-500">'
                            .date('d/m/Y H:i', strtotime($row['login_time'])).
                        '</td>
                        <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-500">'
                        .htmlspecialchars($row['ip_address']).
                        '</td>
                        <td>Maroc</td>
                        <td>Windows</td>
                        </tr>';
                        }
                        } else {
                        echo '<tr>
                        <td colspan="2" class="px-6 py-4 text-center text-sm text-gray-500">
                        Aucun historique de connexion
                        </td>
                        </tr>';
                        }
                        $stmt->close();
                        ?>
                </tbody>
            </table>
                    </div>
                </div>
            </div>
        </section>

        <!-- Section Profil -->
        <section id="profile" class="content-section">
            <h2 class="text-3xl font-bold text-white mb-8">Mon profil</h2>
            
            <div class="grid grid-cols-1 md:grid-cols-3 gap-6">
                <div class="md:col-span-2">
                    <div class="bg-white bg-opacity-90 rounded-xl shadow-md overflow-hidden">
                        <div class="p-6 border-b border-gray-200">
                            <h3 class="text-xl font-semibold">Informations personnelles</h3>
                        </div>
                        <div class="p-6">
                            <form>
                                <div class="grid grid-cols-1 md:grid-cols-2 gap-4 mb-4">
                                    <div>
                                        <label class="block text-sm font-medium text-gray-700 mb-1">Nom complet</label>
                                        <input type="text" value="<?= htmlspecialchars($user['fullname']) ?>" class="w-full px-3 py-2 border border-gray-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-500" readonly>
                                    </div>
                                    <div>
                                        <label class="block text-sm font-medium text-gray-700 mb-1">Adresse email</label>
                                        <input type="email" value="<?= htmlspecialchars($user['email']) ?>" class="w-full px-3 py-2 border border-gray-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-500" readonly>
                                    </div>
                                </div>
                                <div>
                                    <label class="block text-sm font-medium text-gray-700 mb-1">Date d'inscription</label>
                                    <input type="email" value="<?= htmlspecialchars($user['created_at']) ?>" class="w-full px-3 py-2 border border-gray-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-500" readonly>
                                </div>
                                <br>
                                <button type="submit" class="bg-blue-500 hover:bg-blue-600 text-white font-medium py-2 px-4 rounded-lg transition">
                                    Mettre à jour
                                </button>
                            </form>
                        </div>
                    </div>
                </div>
                
                <div>
                <div class="bg-white bg-opacity-90 rounded-xl shadow-md overflow-hidden mb-6">
    <div class="p-6 border-b border-gray-200">
        <h3 class="text-xl font-semibold">Changer de mot de passe</h3>
    </div>
    <div class="p-6">
        <form method="POST" action="update_password.php">
            <!-- Token CSRF pour la sécurité -->
            <input type="hidden" name="csrf_token" value="<?php echo $_SESSION['csrf_token']; ?>">
            
            <div class="mb-4">
                <label for="current_password" class="block text-sm font-medium text-gray-700 mb-1">Mot de passe actuel</label>
                <input type="password" id="current_password" name="current_password" required
                       class="w-full px-3 py-2 border border-gray-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-500">
            </div>
            <div class="mb-4">
                <label for="new_password" class="block text-sm font-medium text-gray-700 mb-1">Nouveau mot de passe</label>
                <input type="password" id="new_password" name="new_password" required minlength="8"
                       class="w-full px-3 py-2 border border-gray-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-500">
                <p class="text-xs text-gray-500 mt-1">Minimum 8 caractères avec majuscules, minuscules et chiffres</p>
            </div>
            <div class="mb-4">
                <label for="confirm_password" class="block text-sm font-medium text-gray-700 mb-1">Confirmer le nouveau mot de passe</label>
                <input type="password" id="confirm_password" name="confirm_password" required
                       class="w-full px-3 py-2 border border-gray-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-500">
            </div>
            <button type="submit" name="change_password" 
                    class="w-full bg-blue-500 hover:bg-blue-600 text-white font-medium py-2 px-4 rounded-lg transition">
                Changer le mot de passe
            </button>
        </form>
    </div>
</div>
                    
                    <div class="bg-white bg-opacity-90 rounded-xl shadow-md overflow-hidden">
                        <div class="p-6 border-b border-gray-200">
                            <h3 class="text-xl font-semibold text-red-600">Zone dangereuse</h3>
                        </div>
                        <div class="p-6">
                            <div class="mb-4">
                                <h4 class="font-semibold mb-2">Supprimer mon compte</h4>
                                <p class="text-sm text-gray-600 mb-3">Cette action est irréversible. Toutes vos données seront définitivement supprimées.</p>
                                <button onclick="showDeleteModal()" class="w-full bg-red-500 hover:bg-red-600 text-white font-medium py-2 px-4 rounded-lg transition flex items-center justify-center">
                                    <i class="fas fa-exclamation-triangle mr-2"></i> Supprimer mon compte
                                </button>
<!-- Modal de confirmation -->
                                <div id="deleteModal" class="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center hidden z-50">
                                    <div class="bg-white rounded-lg p-6 max-w-md w-full">
                                        <h3 class="text-xl font-bold text-red-600 mb-4">Confirmer la suppression</h3>
                                        <p class="mb-4">Cette action est irréversible. Toutes vos données seront définitivement supprimées.</p>
        
                                        <form method="POST" action="delete_account.php" id="deleteAccountForm">
                                            <input type="hidden" name="csrf_token" value="<?= $_SESSION['csrf_token'] ?>">
            
                                            <div class="mb-4">
                                                <label for="password" class="block text-sm font-medium text-gray-700 mb-1">
                                Entrez votre mot de passe pour confirmer
                                                </label>
                                                <input type="password" id="password" name="password" required 
                                                class="w-full px-3 py-2 border border-gray-300 rounded-md">
                                            </div>
            
                                            <div class="flex justify-end space-x-3">
                                                <button type="button" onclick="hideDeleteModal()" class="px-4 py-2 border border-gray-300 rounded-md">
                                                    Annuler
                                                </button>
                                                <button type="submit" class="bg-red-500 text-white px-4 py-2 rounded-md hover:bg-red-600">
                                                    Confirmer la suppression
                                                </button>
                                            </div>
                                        </form>
                                    </div>
                                </div>
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        </section>
    </main>

    <script>
        // Gestion des sections
        function showSection(sectionId) {

            const url = new URL(window.location.href);
            url.searchParams.set('section', sectionId);

            if (sectionId === 'my-keys' && url.searchParams.get('sort')) {
                url.searchParams.set('sort', url.searchParams.get('sort'));
            }
    
            history.pushState({}, '', url);

            document.querySelectorAll('.content-section').forEach(section => {
                section.classList.add('hidden');
                section.classList.remove('active');
            });
            
            const activeSection = document.getElementById(sectionId);
            if (activeSection) {
                activeSection.classList.remove('hidden');
                activeSection.classList.add('active');
            }
            
            // Mettre à jour le menu actif
            document.querySelectorAll('.nav-menu li').forEach(li => {
                li.classList.remove('active');
                li.classList.remove('bg-white', 'bg-opacity-10');
            });
            
            const activeTab = document.querySelector(`.nav-menu a[onclick*="${sectionId}"]`).parentElement;
            activeTab.classList.add('active');
            activeTab.classList.add('bg-white', 'bg-opacity-10');
            
            // Scroll vers le haut
            window.scrollTo(0, 0);
        }

        // Gestion des onglets de génération de clés
        // Mettre à jour la gestion des onglets pour inclure les nouveaux types
document.querySelectorAll('.key-type-btn').forEach(btn => {
    btn.addEventListener('click', function() {
        document.querySelectorAll('.key-type-btn').forEach(b => {
            b.classList.remove('active');
            b.classList.add('bg-white', 'bg-opacity-20', 'text-white');
            b.classList.remove('bg-white', 'text-blue-500');
        });
        
        this.classList.add('active');
        this.classList.remove('bg-white', 'bg-opacity-20', 'text-white');
        this.classList.add('bg-white', 'text-blue-500');
        
        document.querySelectorAll('.key-form').forEach(form => {
            form.classList.add('hidden');
            form.classList.remove('active');
        });
        
        const formId = this.id.replace('Tab', 'KeyForm');
        document.getElementById(formId).classList.remove('hidden');
        document.getElementById(formId).classList.add('active');
    });
});

        // Gestion de la copie des clés
        document.querySelectorAll('.copy-btn').forEach(btn => {
            btn.addEventListener('click', async function() {
                try {
                    await navigator.clipboard.writeText(this.dataset.content);
                    showToast('Clé copiée dans le presse-papiers !', 'success');
                } catch (err) {
                    showToast('Échec de la copie', 'error');
                    console.error('Failed to copy:', err);
                }
            });
        });

        // Gestion de l'affichage complet des clés
        // Gestion de l'affichage complet des clés
document.querySelectorAll('.toggle-key-btn').forEach(btn => {
    btn.addEventListener('click', function() {
        const pre = this.previousElementSibling;
        const fullKey = pre.dataset.fullKey;
        
        if (pre.textContent.trim().endsWith('...')) {
            pre.textContent = fullKey;
            this.textContent = 'Voir moins';
        } else {
            pre.textContent = fullKey.substring(0, 100) + '...';
            this.textContent = 'Voir plus';
        }
    });
});

        // Gestion de la suppression des clés
        document.querySelectorAll('.delete-key-btn').forEach(btn => {
            btn.addEventListener('click', function() {
                if (confirm('Êtes-vous sûr de vouloir supprimer cette clé ? Cette action est irréversible.')) {
                    const keyId = this.dataset.keyId;
                    fetch(`delete_key.php?id=${keyId}`, {
                        method: 'DELETE'
                    })
                    .then(response => response.json())
                    .then(data => {
                        if (data.success) {
                            this.closest('.key-card').classList.add('opacity-0');
                            setTimeout(() => {
                                this.closest('.key-card').remove();
                                showToast('Clé supprimée avec succès', 'success');
                            }, 300);
                        } else {
                            showToast('Erreur lors de la suppression', 'error');
                        }
                    })
                    .catch(error => {
                        console.error('Error:', error);
                        showToast('Erreur lors de la suppression', 'error');
                    });
                }
            });
        });

        // Fonction pour afficher les toasts
        function showToast(message, type) {
            const toastContainer = document.getElementById('toast');
            toastContainer.className = `toast fixed top-4 right-4 z-50 px-6 py-3 rounded-lg shadow-lg text-white ${
                type === 'success' ? 'bg-green-500' : 'bg-red-500'
            }`;
            toastContainer.innerHTML = `
                <div class="flex items-center">
                    <i class="fas ${type === 'success' ? 'fa-check-circle' : 'fa-exclamation-circle'} mr-2"></i>
                    <span>${message}</span>
                </div>
            `;
            toastContainer.classList.remove('hidden');
            
            setTimeout(() => {
                toastContainer.classList.add('hidden');
            }, 3000);
        }

        // Fonction de déconnexion
        function logout() {
            fetch('logout.php')
                .then(() => window.location.href = 'login.php')
                .catch(err => {
                    console.error('Erreur:', err);
                    showToast('Erreur lors de la déconnexion', 'error');
                });
        }

        function showDeleteModal() {
            document.getElementById('deleteModal').classList.remove('hidden');
        }

        function hideDeleteModal() {
            document.getElementById('deleteModal').classList.add('hidden');
    }   
        // Initialisation
        document.addEventListener('DOMContentLoaded', () => {
        // Lire la section depuis l'URL ou utiliser 'home' par défaut
            const urlParams = new URLSearchParams(window.location.search);
            const section = urlParams.get('section') || 'home';
            showSection(section);
    
    // Stocker les clés complètes pour l'affichage
            document.querySelectorAll('.key-value').forEach(el => {
                if (el.textContent.endsWith('...')) {
                    el.parentElement.dataset.fullKey = el.textContent;
            }
        });
            
            // Afficher un toast si message en session
            <?php if (isset($_SESSION['toast'])): ?>
                showToast('<?= addslashes($_SESSION['toast']['message']) ?>', '<?= $_SESSION['toast']['type'] ?>');
                <?php unset($_SESSION['toast']); ?>
            <?php endif; ?>
        });
        document.getElementById('sort-keys').addEventListener('change', function() {
            const url = new URL(window.location.href);
            url.searchParams.set('sort', this.value);
            url.searchParams.set('section', 'my-keys'); // Forcer la section mes clés
            url.searchParams.delete('page'); // Retour à la page 1 après tri
            window.location.href = url.toString();
        });

        
        function toggleTheme() {
            const html = document.documentElement;
    const isDark = html.getAttribute('data-theme') === 'dark';
    const themeToggle = document.getElementById('themeToggle');
    
    html.setAttribute('data-theme', isDark ? 'light' : 'dark');
    localStorage.setItem('theme', isDark ? 'light' : 'dark');
    
    // Mettre à jour l'icône et le texte
    themeToggle.innerHTML = `
        <i class="fas ${isDark ? 'fa-sun' : 'fa-moon'}"></i>
        <span class="text-white">Mode ${isDark ? 'clair' : 'sombre'}</span>
    `;
}

// Initialisation du thème
function initTheme() {
    const savedTheme = localStorage.getItem('theme') || 'light';
    const systemDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
    const theme = savedTheme === 'system' ? (systemDark ? 'dark' : 'light') : savedTheme;
    
    document.documentElement.setAttribute('data-theme', theme);
    document.getElementById('themeToggle').addEventListener('click', toggleTheme);
    // Recharger les couleurs des charts si affichés
if (document.getElementById('home').classList.contains('active')) {
    initCharts();
}

    
    // Mettre à jour le bouton
    const themeToggle = document.getElementById('themeToggle');
    themeToggle.innerHTML = `
        <i class="fas ${theme === 'dark' ? 'fa-moon' : 'fa-sun'}"></i>
        <span class="text-white">Mode ${theme === 'dark' ? 'sombre' : 'clair'}</span>
    `;
}

// Appeler initTheme au chargement
document.addEventListener('DOMContentLoaded', initTheme);

let keyTypeChart = null;
let keyStatusChart = null;

function getThemeColors() {
    const isDark = document.documentElement.getAttribute('data-theme') === 'dark';

    return {
        text: isDark ? '#f8fafc' : '#1e293b',
        grid: isDark ? '#334155' : '#e5e7eb',
        legendText: isDark ? '#ffffff' : '#1e293b', // <== ADD THIS
        bg1: 'rgba(54, 162, 235, 0.7)',
        bg2: 'rgba(153, 102, 255, 0.7)',
        bg3: 'rgba(75, 192, 192, 0.7)',
        bg4: 'rgba(255, 159, 64, 0.7)',
        bg5: 'rgba(255, 99, 132, 0.7)',
        bg6: 'rgba(255, 206, 86, 0.7)',
    };
}

function initCharts() {
    const ctxType = document.getElementById('keyTypeChart').getContext('2d');
    const ctxStatus = document.getElementById('keyStatusChart').getContext('2d');
    const theme = getThemeColors();

    const typeData = Object.values(<?= json_encode($keyStats['types']) ?>);
    const typeLabels = Object.keys(<?= json_encode($keyStats['types']) ?>);

    const statusData = Object.values(<?= json_encode($keyStats['status']) ?>);

    if (keyTypeChart) keyTypeChart.destroy();
    if (keyStatusChart) keyStatusChart.destroy();

    keyTypeChart = new Chart(ctxType, {
        type: 'doughnut',
        data: {
            labels: typeLabels,
            datasets: [{
                data: typeData,
                backgroundColor: [
                    theme.bg1, theme.bg2, theme.bg3, theme.bg4
                ],
                borderWidth: 2,
                borderColor: theme.text
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: '65%',
            animation: {
                animateRotate: true,
                animateScale: true
            },
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: {
                        color: theme.legendText,
                        boxWidth: 20,
                        padding: 10
                    }
                },
                title: {
                    display: true,
                    text: 'Répartition par type',
                    font: { size: 18 },
                    color: theme.text
                },
                tooltip: {
                    callbacks: {
                        label: ctx => `${ctx.label}: ${ctx.raw} clés`
                    }
                }
            }
        }
    });

    keyStatusChart = new Chart(ctxStatus, {
        type: 'bar',
        data: {
            labels: ['Actives', 'Inactives', 'Expirent bientôt'],
            datasets: [{
                data: statusData,
                backgroundColor: [theme.bg3, theme.bg5, theme.bg6],
                borderRadius: 8,
                barThickness: 40
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            animation: {
                duration: 700,
                easing: 'easeOutQuart'
            },
            scales: {
                x: {
                    ticks: { color: theme.text },
                    grid: { display: false }
                },
                y: {
                    beginAtZero: true,
                    ticks: {
                        precision: 0,
                        color: theme.text
                    },
                    grid: {
                        color: theme.grid
                    }
                }
            },
            plugins: {
                legend: { display: false },
                title: {
                    display: true,
                    text: 'État des clés',
                    font: { size: 18 },
                    color: theme.text
                },
                tooltip: {
                    callbacks: {
                        label: ctx => `${ctx.raw} clés`
                    }
                }
            }
        }
    });
}

    </script>
</body>
</html>