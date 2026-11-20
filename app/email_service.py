from django.core.mail import EmailMessage
from django.conf import settings
from django.template.loader import render_to_string
import os
import mimetypes


def send_payment_confirmation_email(withdrawal_request, payment_proof):
    """
    Send payment confirmation email with receipt attachment
    """

    try:
        user = withdrawal_request.user

        subject = f"💸 Withdrawal paid - ₹{withdrawal_request.amount} · Roz Pick"

        context = {
            'user_name': user.get_full_name() or user.username,
            'amount': withdrawal_request.amount,
            'withdrawal_id': withdrawal_request.id,
            'payment_method': withdrawal_request.payment_method,
            'timestamp': withdrawal_request.paid_at.strftime('%d %b %Y, %I:%M %p')
            if withdrawal_request.paid_at else '',
        }

        html_message = render_to_string(
            'payment_confirmation.html',
            context
        )

        email = EmailMessage(
            subject=subject,
            body=html_message,
            from_email=settings.DEFAULT_FROM_EMAIL,
            to=[user.email],
        )

        email.content_subtype = "html"

        # Attach payment receipt/proof
        if payment_proof and payment_proof.proof_file:

            file_path = payment_proof.proof_file.path

            if os.path.exists(file_path):

                content_type, encoding = mimetypes.guess_type(file_path)

                if content_type is None:
                    content_type = 'application/octet-stream'

                with open(file_path, 'rb') as f:
                    email.attach(
                        os.path.basename(file_path),
                        f.read(),
                        content_type
                    )

        email.send(fail_silently=False)

        print(f"Payment confirmation email sent to {user.email}")

        return True

    except Exception as e:
        print("EMAIL SEND ERROR:", str(e))
        return False
    
def send_withdrawal_rejection_email(withdrawal_request, reason):
    """
    Send withdrawal rejection email
    """

    try:
        user = withdrawal_request.user

        subject = f"Withdrawal not approved - ₹{withdrawal_request.amount} · Roz Pick"

        context = {
            'user_name': user.get_full_name() or user.username,
            'amount': withdrawal_request.amount,
            'withdrawal_id': withdrawal_request.id,
            'reason': reason,
        }

        html_message = render_to_string(
            'withdrawal_rejected.html',
            context
        )

        email = EmailMessage(
            subject=subject,
            body=html_message,
            from_email=settings.DEFAULT_FROM_EMAIL,
            to=[user.email],
        )

        email.content_subtype = "html"

        email.send(fail_silently=False)

        print(f"Withdrawal rejection email sent to {user.email}")

        return True

    except Exception as e:
        print("REJECTION EMAIL ERROR:", str(e))
        return False
    