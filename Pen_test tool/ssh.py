import paramiko
def attempt_login(self, password):
    try:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(self.target, port=self.port, username=self.username, password=password, timeout=5)
        client.close()
        return True
    except:
        return False