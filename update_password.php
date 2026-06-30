<?php
session_start();
require 'config.php';

// Vérifier si l'utilisateur est connecté
if (!isset($_SESSION['id'])) {
    header("Location: login.php");
    exit();
}

// Vérification CSRF
if (empty($_POST['csrf_token']) || $_POST['csrf_token'] !== $_SESSION['csrf_token']) {
    $_SESSION['toast'] = [
        'type' => 'error',
        'message' => "Token de sécurité invalide"
    ];
    header("Location: dashboard.php");
    exit();
}

if (isset($_POST['change_password'])) {
    $current_password = $_POST['current_password'];
    $new_password = $_POST['new_password'];
    $confirm_password = $_POST['confirm_password'];
    $user_id = $_SESSION['id'];

    // Vérification des mots de passe
    if ($new_password !== $confirm_password) {
        $_SESSION['toast'] = [
            'type' => 'error',
            'message' => "Les nouveaux mots de passe ne correspondent pas"
        ];
        header("Location: dashboard.php");
        exit();
    }

    // Vérification de la force du mot de passe
    if (strlen($new_password) < 8 || !preg_match('/[A-Z]/', $new_password) || !preg_match('/[a-z]/', $new_password) || !preg_match('/[0-9]/', $new_password)) {
        $_SESSION['toast'] = [
            'type' => 'error',
            'message' => "Le mot de passe doit contenir au moins 8 caractères avec majuscules, minuscules et chiffres"
        ];
        header("Location: dashboard.php");
        exit();
    }

    // Récupérer le mot de passe actuel
    $stmt = $conn->prepare("SELECT password FROM users WHERE id = ?");
    $stmt->bind_param("i", $user_id);
    $stmt->execute();
    $stmt->bind_result($hashed_password);
    $stmt->fetch();
    $stmt->close();

    // Vérifier le mot de passe actuel
    if (!password_verify($current_password, $hashed_password)) {
        $_SESSION['toast'] = [
            'type' => 'error',
            'message' => "Mot de passe actuel incorrect"
        ];
        header("Location: dashboard.php");
        exit();
    }

    // Hasher le nouveau mot de passe
    $new_hashed_password = password_hash($new_password, PASSWORD_DEFAULT);

    // Mettre à jour dans la base de données
    $update_stmt = $conn->prepare("UPDATE users SET password = ? WHERE id = ?");
    $update_stmt->bind_param("si", $new_hashed_password, $user_id);

    if ($update_stmt->execute()) {
        $_SESSION['toast'] = [
            'type' => 'success',
            'message' => "Mot de passe changé avec succès"
        ];
        
        // Optionnel : Envoyer un email de confirmation
        // send_password_change_email($_SESSION['email']);
    } else {
        $_SESSION['toast'] = [
            'type' => 'error',
            'message' => "Erreur lors de la mise à jour du mot de passe"
        ];
    }
    
    $update_stmt->close();
    header("Location: dashboard.php");
    exit();
}
?>