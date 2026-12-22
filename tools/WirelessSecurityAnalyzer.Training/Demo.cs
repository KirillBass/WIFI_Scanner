using SkiaSharp;

internal static class Demo
{
    // Original, neutral examples written for this program. No downloaded data.
    public static Dataset Create(string folder)
    {
        const string a = "demo.space", b = "demo.garden", c = "demo.warm";
        var rows = new List<Sample>();
        void Text(string split, string label, params string[] samples)
        {
            foreach (var s in samples)
                rows.Add(new("Text", split, "t" + rows.Count, s, label.Length == 0 ? [] : label.Split(',')));
        }

        Text("train", a, "Орбитальная станция ведёт наблюдение за планетой", "Телескоп обнаружил звезду",
            "Ракета вывела спутник на орбиту", "Космонавт исследует лунный грунт", "Звёзды далёкой галактики",
            "Экспедиция в космос изучает Марс", "Планета движется вокруг Солнца", "Полёт в космос начинается с запуска ракеты",
            "Обсерватория наблюдает за движением кометы", "Спутник передал снимки Луны");
        Text("train", b, "Яблоня растёт в саду", "Садовник посадил саженцы в саду", "Урожай овощей созрел на грядках",
            "После полива рассада выросла", "Уход за почвой в теплице", "Семена томатов готовы к посеву",
            "В саду зацвели фруктовые деревья", "Полив растений утром", "Разрыхлить почву на грядке", "Садовод собирает яблоки");
        Text("train", "", "Заявка на ремонт принтера", "В кавычках написано слово телескоп", "Электричка прибыла на станцию",
            "Новый учебный год", "Выставка акварели", "Телефонный справочник", "Список покупок на неделю", "Проверка орфографии");
        Text("train", a + "," + b, "Космонавт вырастил рассаду овощей на орбите");
        Text("validation", a, "Спутник планеты на орбите", "Исследование далёкой галактики", "Телескоп наблюдает за Луной");
        Text("validation", b, "Садовник готовит почву", "Ранний урожай в теплице", "Весной яблоня зацвела");
        Text("validation", "", "В словаре приведено слово яблоня", "Проезд до станции", "Программа конференции");
        Text("test", a, "Орбитальная станция принимает корабль", "Новый спутник Марса запущен ракетой", "Наблюдение за Солнцем");
        Text("test", b, "Садовод выращивает овощи на грядке", "Яблоня дала урожай", "Посев семян в теплице");
        Text("test", a + "," + b, "В космосе на орбите ведётся полив рассады");
        Text("test", "", "В упражнении подчеркните существительное телескоп", "Раздел о пунктуации", "Встреча на станции метро");
        var random = new Random(1701);
        for (int i = 0; i < 48; i++)
        {
            var warm = i % 2 == 0;
            using var image = new SKBitmap(64, 64);
            for (int y = 0; y < 8; y++)
            for (int x = 0; x < 8; x++)
            {
                byte high = (byte)random.Next(150, 255), low = (byte)random.Next(15, 140);
                var color = new SKColor(warm ? high : low, (byte)random.Next(50, 210), warm ? low : high);
                for (int dy = 0; dy < 8; dy++)
                for (int dx = 0; dx < 8; dx++) image.SetPixel(8 * x + dx, 8 * y + dy, color);
            }
            string file = $"tile{i}.png";
            using var data = image.Encode(SKEncodedImageFormat.Png, 100);
            File.WriteAllBytes(Path.Combine(folder, file), data.ToArray());
            rows.Add(new("Images", i < 28 ? "train" : i < 38 ? "validation" : "test", "i" + i, file, warm ? [c] : []));
        }
        return new("demo-1", "WSA · синтетические русские предложения и цветные мозаики, seed 1701", true, [.. rows],
            new() { [a] = "Космос", [b] = "Сад", [c] = "Тёплые цвета" });
    }
}
