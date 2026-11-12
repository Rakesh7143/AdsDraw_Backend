class CacheKeys:

    # ---- TTLs (seconds) ----
    TTL_SHORT = 30          # fast-changing: dashboard stats
    TTL_MEDIUM = 300        # 5 min: leaderboard
    TTL_LONG = 21600        # 6 hr: winners/prize pool (invalidated explicitly on change)
    TTL_PROFILE = 3600      # 1 hr: user profile

    @staticmethod
    def dashboard(user_id):
        return f"dashboard:{user_id}"

    @staticmethod
    def profile(user_id):
        return f"profile:{user_id}"

    @staticmethod
    def leaderboard():
        return "leaderboard:referrals"

    @staticmethod
    def winners(date_str):
        # date-scoped so yesterday's cache doesn't leak into today
        return f"today_winners:{date_str}"

    @staticmethod
    def prize_pool(date_str):
        return f"today_prize_pool:{date_str}"