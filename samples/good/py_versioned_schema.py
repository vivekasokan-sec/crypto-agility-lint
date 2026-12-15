
class ApiToken(models.Model):
    format_version = models.IntegerField()
    algorithm = models.CharField(max_length=32)
    signature = models.BinaryField()
