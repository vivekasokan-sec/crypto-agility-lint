
class ApiToken(models.Model):
    algorithm = models.CharField(max_length=32)
    signature = models.BinaryField()
