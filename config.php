<?php
// config.php
require_once __DIR__ . '/env_loader.php';

$conn = mysqli_connect(
    getenv('DB_HOST'),
    getenv('DB_USER'),
    getenv('DB_PASS'),
    getenv('DB_NAME')
);

if (!$conn) {
    die("Connection failed: " . mysqli_connect_error());
}

function checkBruteForce($conn, $email, $ip) {
    $max_attempts = 5; 
    $block_time = 5 * 60; // 5 minutes for testing

    $stmt = $conn->prepare("
        SELECT attempts, is_blocked, blocked_until 
        FROM login_attempts 
        WHERE (email = ? OR ip_address = ?)
        AND last_attempt > DATE_SUB(NOW(), INTERVAL 1 HOUR)
    ");
    $stmt->bind_param("ss", $email, $ip);
    $stmt->execute();
    $result = $stmt->get_result()->fetch_assoc();

    if ($result) {
        if ($result['is_blocked'] && strtotime($result['blocked_until']) > time()) {
            return true;
        } elseif ($result['attempts'] >= $max_attempts) {
            // Block the user
            $blocked_until = date('Y-m-d H:i:s', time() + $block_time);
            $stmt = $conn->prepare("
                UPDATE login_attempts 
                SET is_blocked = 1, blocked_until = ?
                WHERE (email = ? OR ip_address = ?)
            ");
            $stmt->bind_param("sss", $blocked_until, $email, $ip);
            $stmt->execute();
            return true;
        }
    }
    return false;
}
function recordFailedAttempt($conn, $email, $ip) {
    // First try to update existing record
    $stmt = $conn->prepare("
        UPDATE login_attempts 
        SET attempts = attempts + 1, 
            last_attempt = NOW() 
        WHERE email = ? OR ip_address = ?
    ");
    $stmt->bind_param("ss", $email, $ip);
    $stmt->execute();
    
    // If no rows affected, insert new record
    if ($stmt->affected_rows === 0) {
        $insert = $conn->prepare("
            INSERT INTO login_attempts (ip_address, email, attempts, last_attempt)
            VALUES (?, ?, 1, NOW())
        ");
        $insert->bind_param("ss", $ip, $email);
        $insert->execute();
    }
}
function clearLoginAttempts($conn, $email, $ip) {
    // Clear all failed attempts for this email/IP after successful login
    $stmt = $conn->prepare("DELETE FROM login_attempts WHERE email = ? OR ip_address = ?");
    $stmt->bind_param("ss", $email, $ip);
    $stmt->execute();
    $stmt->close();
}
?>
