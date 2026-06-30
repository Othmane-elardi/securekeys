<?php
session_start();
require 'config.php';

if (!isset($_SESSION['id'])) {
    header("Location: login.php");
    exit();
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    die("Méthode non autorisée");
}

// Vérification CSDR
if (!hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'])) {
    die("Token CSRF invalide");
}

$key_id = filter_var($_POST['key_id'], FILTER_VALIDATE_INT);
$user_id = $_SESSION['id'];

try {
    // Réactiver ET définir une nouvelle expiration
    $stmt = $conn->prepare("UPDATE keys_security 
                          SET is_active = 1, 
                              expires_at = DATE_ADD(NOW(), INTERVAL 30 DAY) 
                          WHERE id = ? 
                          AND user_id = ?
                          AND is_active = 0");
    $stmt->bind_param("ii", $key_id, $user_id);
    $stmt->execute();

    if ($conn->affected_rows > 0) {
        $_SESSION['toast'] = ['type' => 'success', 'message' => 'Clé réactivée pour 30 jours'];
    } else {
        $_SESSION['toast'] = ['type' => 'error', 'message' => 'Clé non trouvée ou déjà active'];
    }

} catch (Exception $e) {
    error_log("Erreur réactivation clé: " . $e->getMessage());
    $_SESSION['toast'] = ['type' => 'error', 'message' => 'Erreur technique'];
}

header("Location: dashboard.php");
exit();