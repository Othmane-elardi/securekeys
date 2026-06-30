<?php
require 'config.php';

header('Content-Type: application/json');

$email = $_GET['email'] ?? '';
$ip = $_SERVER['REMOTE_ADDR'];

$stmt = $conn->prepare("
    SELECT blocked_until 
    FROM login_attempts 
    WHERE (email = ? OR ip_address = ?)
    AND is_blocked = TRUE
    AND blocked_until > NOW()
    LIMIT 1
");
$stmt->bind_param("ss", $email, $ip);
$stmt->execute();
$result = $stmt->get_result()->fetch_assoc();

if ($result) {
    $seconds_left = strtotime($result['blocked_until']) - time();
    echo json_encode(['blocked' => true, 'seconds_left' => $seconds_left]);
} else {
    echo json_encode(['blocked' => false]);
}