<?php
session_start();
require 'config.php';
require 'send_mailer.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header("Location: dashboard.php");
    exit();
}

// Vérification CSRF
if (empty($_POST['csrf_token']) || $_POST['csrf_token'] !== $_SESSION['csrf_token']) {
    $_SESSION['toast'] = ['type' => 'error', 'message' => 'Token de sécurité invalide'];
    header("Location: dashboard.php");
    exit();
}

$key_id = filter_input(INPUT_POST, 'key_id', FILTER_VALIDATE_INT);
if (!$key_id) {
    $_SESSION['toast'] = ['type' => 'error', 'message' => 'ID de clé invalide'];
    header("Location: dashboard.php");
    exit();
}

// Récupération des données avant suppression
$stmtSelect = $conn->prepare("
    SELECT ks.public_key, ks.key_value, ks.key_type, u.email, u.fullname 
    FROM keys_security ks
    INNER JOIN users u ON ks.user_id = u.id
    WHERE ks.id = ? AND ks.user_id = ?
");
$stmtSelect->bind_param("ii", $key_id, $_SESSION['id']);
$stmtSelect->execute();
$result = $stmtSelect->get_result();
$keyData = $result->fetch_assoc();
$stmtSelect->close();

if (!$keyData) {
    $_SESSION['toast'] = ['type' => 'error', 'message' => 'Clé introuvable ou accès refusé'];
    header("Location: dashboard.php");
    exit();
}

// Suppression de la clé
$stmtDelete = $conn->prepare("DELETE FROM keys_security WHERE id = ? AND user_id = ?");
$stmtDelete->bind_param("ii", $key_id, $_SESSION['id']);

if ($stmtDelete->execute()) {
    // Mapping des types de clés
    $keyTypes = [
        'rsa' => 'RSA',
        'aes' => 'AES',
        'api' => 'API',
        'ed25519' => 'Ed25519'
    ];
    
    // Récupération du nom du type de clé
    $keyType = $keyData['key_type'];
    $keyTypeName = $keyTypes[$keyType] ?? strtoupper($keyType);
    
    // Préparation de l'email
    $subject = "Suppression de votre clé $keyTypeName";
    
    // Construction du corps différemment selon le type de clé
    $body = "Bonjour " . htmlspecialchars($keyData['fullname']) . ",<br><br>"
          . "Votre clé de type <strong>$keyTypeName</strong> a été supprimée avec succès :<br><br>";
    
    if (in_array($keyType, ['rsa', 'ed25519'])) {
        $body .= "<strong>Clé publique :</strong><br><pre>" . htmlspecialchars($keyData['public_key']) . "</pre><br>";
    } elseif (in_array($keyType, ['aes', 'api'])) {
        $body .= "<strong>Valeur de la clé :</strong><br><pre>" . htmlspecialchars($keyData['key_value']) . "</pre><br>";
    }
    
    $body .= "Cette clé n'est plus active dans notre système.<br><br>"
          . "Cordialement,<br>L'équipe de sécurité";

    sendEmail($keyData['email'], $subject, $body);
    
    $_SESSION['toast'] = ['type' => 'success', 'message' => 'Clé supprimée avec succès'];
} else {
    $_SESSION['toast'] = ['type' => 'error', 'message' => 'Erreur lors de la suppression'];
}

$stmtDelete->close();
header("Location: dashboard.php");
exit();
?>