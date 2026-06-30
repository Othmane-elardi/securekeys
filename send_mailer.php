<?php
session_start();
require __DIR__ . '/vendor/autoload.php';
require_once __DIR__ . '/env_loader.php';

use PHPMailer\PHPMailer\PHPMailer;
use PHPMailer\PHPMailer\Exception;

function sendEmail($to, $subject, $body){
    $mail = new PHPMailer(true);
    try{
        $mail->isSMTP();
        $mail->Host       = getenv('SMTP_HOST');
        $mail->SMTPAuth   = true;
        $mail->Username   = getenv('SMTP_USERNAME');
        $mail->Password   = getenv('SMTP_PASSWORD');
        $mail->SMTPSecure = PHPMailer::ENCRYPTION_STARTTLS;
        $mail->Port       = (int) getenv('SMTP_PORT');

        $mail->setFrom(getenv('SMTP_USERNAME'), 'SecureKeys');
        $mail->addAddress($to);

        $mail->isHTML(true);

        $mail->CharSet = 'UTF-8';
        $mail->Subject = mb_encode_mimeheader($subject, 'UTF-8');
        $mail->Body = $body;

        $mail->send();
        return true;
    }
    catch (Exception $e) {
        error_log("Erreur envoi email: " . $mail->ErrorInfo);
        return false;
    }
}
