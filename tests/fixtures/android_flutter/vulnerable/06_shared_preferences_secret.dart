Future<void> saveToken(SharedPreferences prefs, String token) async {
  await prefs.setString('auth_token', token);
}
