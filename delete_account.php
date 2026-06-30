<?php
require 'config.php';
session_start();

if (!isset($_SESSION['id'])) {
    header("Location: login.php");
    exit();
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Vérifier le token CSRF
    if (!isset($_POST['csrf_token']) || $_POST['csrf_token'] !== $_SESSION['csrf_token']) {
        $_SESSION['toast'] = ['type' => 'error', 'message' => 'Token CSRF invalide'];
        header("Location: dashboard.php");
        exit();
    }

    // Vérifier le mot de passe
    $password = $_POST['password'];
    $stmt = $conn->prepare("SELECT password FROM users WHERE id = ?");
    $stmt->bind_param("i", $_SESSION['id']);
    $stmt->execute();
    $result = $stmt->get_result();
    $user = $result->fetch_assoc();
    
    if (!password_verify($password, $user['password'])) {
        $_SESSION['toast'] = ['type' => 'error', 'message' => 'Mot de passe incorrect'];
        header("Location: dashboard.php?section=profile");
        exit();
    }

    try {
        // Commencer une transaction
        $conn->begin_transaction();

        // 1. Supprimer les clés de l'utilisateur
        $stmt = $conn->prepare("DELETE FROM keys_security WHERE user_id = ?");
        $stmt->bind_param("i", $_SESSION['id']);
        $stmt->execute();

        // 2. Supprimer l'historique de connexion
        $stmt = $conn->prepare("DELETE FROM login_history WHERE user_id = ?");
        $stmt->bind_param("i", $_SESSION['id']);
        $stmt->execute();

        // 3. Supprimer l'utilisateur
        $stmt = $conn->prepare("DELETE FROM users WHERE id = ?");
        $stmt->bind_param("i", $_SESSION['id']);
        $stmt->execute();

        // Valider la transaction
        $conn->commit();

        // Déconnecter l'utilisateur
        session_destroy();
        
        $_SESSION['toast'] = ['type' => 'success', 'message' => 'Votre compte a été supprimé avec succès'];
        header("Location: login.php");
        exit();

    } catch (Exception $e) {
        $conn->rollback();
        error_log("Erreur suppression compte: " . $e->getMessage());
        $_SESSION['toast'] = ['type' => 'error', 'message' => 'Une erreur est survenue lors de la suppression'];
        header("Location: dashboard.php?section=profile");
        exit();
    }
}

header("Location: dashboard.php");
exit();