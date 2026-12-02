import random

from faker import Faker
from decimal import Decimal
from datetime import datetime, timedelta

from django.utils import timezone

from .models import FakeWinner
from .prize_split import split_prize


fake = Faker('en_IN')


def generate_fake_winners(result):

    """
    Generate 7-13 demo winners.
    Prize amounts will be assigned later
    after combining demo and genuine winners.
    """

    fake_count = random.randint(7, 13)

    base_time = timezone.make_aware(
        datetime.combine(
            result.date,
            datetime.min.time()
        )
    )

    fake_winners = []

    for rank in range(1, fake_count + 1):

        first_name = fake.first_name()
        last_name = fake.last_name()

        username = fake.unique.user_name()
        email = fake.unique.email()
        phone = fake.numerify('9#########')

        submitted_at = base_time + timedelta(
            minutes=random.randint(1, 600)
        )

        fake_winners.append(
            FakeWinner(
                result=result,
                name=f"{first_name} {last_name}",

                first_name=first_name,
                last_name=last_name,
                username=username,
                email=email,
                phone_number=phone,

                demo_user_id=random.randint(10000000, 99999999),
                demo_pick_id=random.randint(10000000, 99999999),

                picked_number=result.winning_number,
                submitted_at=submitted_at,

                prize_amount=Decimal('0.00'),
                rank=rank,

                is_winner=True,
                is_demo=True,
            )
        )

    FakeWinner.objects.bulk_create(fake_winners)

    return list(
        FakeWinner.objects.filter(
            result=result
        ).order_by('rank')
    )