import random

from faker import Faker
from decimal import Decimal
from datetime import datetime, timedelta

from django.utils import timezone

from .models import FakeWinner
from .prize_split import split_prize


fake = Faker('en_IN')


def generate_fake_winners(result, payout_pool):

    """
    Generate 7-13 demo winners whenever genuine winners exist.

    Demo users are stored separately.
    No actual wallet credits are performed.
    """

    fake_count = random.randint(7, 13)

    # Generate demo prize amounts.
    demo_amounts = split_prize(
        payout_pool,
        fake_count
    )

    base_time = timezone.make_aware(
        datetime.combine(
            result.date,
            datetime.min.time()
        )
    )

    fake_winners = []

    for rank, amount in enumerate(demo_amounts, start=1):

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

                prize_amount=amount,
                rank=rank,

                is_winner=True,
                is_demo=True,
            )
        )

    FakeWinner.objects.bulk_create(fake_winners)

    return fake_count
