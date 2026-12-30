Future<void> saveTheme(SharedPreferences prefs, String theme) async {
  await prefs.setString('theme', theme);
}
