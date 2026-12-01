using System.Net.Http.Json;
using System.Text.Json.Serialization;

namespace SafelyAI.AI.OllamaClient;

public class OllamaService : IDisposable
{
    private readonly HttpClient _http;

    public string Model { get; set; }

    public OllamaService(string model = "llama3.2", string baseUrl = "http://localhost:11434")
    {
        if (!Uri.TryCreate(baseUrl, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttp || !uri.IsLoopback)
            throw new ArgumentException("Le modèle local doit être servi par une adresse HTTP de boucle locale.", nameof(baseUrl));
        _http = new HttpClient { BaseAddress = uri, Timeout = TimeSpan.FromSeconds(45) };
        Model = model;
    }

    // Vérifie qu'Ollama tourne sur le PC (fonctionne hors ligne).
    public async Task<bool> IsAvailableAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            var response = await _http.GetAsync("/", cancellationToken);
            return response.IsSuccessStatusCode;
        }
        catch (OperationCanceledException) { throw; }
        catch { return false; }
    }

    // Envoie une question au modèle local et renvoie sa réponse complète.
    public async Task<string> GenerateAsync(
        string prompt,
        string? system = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(prompt);
        var request = new GenerateRequest(Model, prompt, system, false);
        var response = await _http.PostAsJsonAsync("/api/generate", request, cancellationToken);
        response.EnsureSuccessStatusCode();
        var data = await response.Content.ReadFromJsonAsync<GenerateResponse>(cancellationToken);
        return data?.Response ?? string.Empty;
    }

    public async Task<string> ChatAsync(
        IReadOnlyList<ChatMessage> messages,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(messages);
        if (messages.Count == 0)
            throw new ArgumentException("La conversation doit contenir au moins un message.", nameof(messages));

        var request = new ChatRequest(Model, messages, false);
        var response = await _http.PostAsJsonAsync("/api/chat", request, cancellationToken);
        response.EnsureSuccessStatusCode();
        var data = await response.Content.ReadFromJsonAsync<ChatResponse>(cancellationToken);
        return data?.Message?.Content ?? string.Empty;
    }

    public async Task<string?> GetVersionAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            var data = await _http.GetFromJsonAsync<VersionResponse>("/api/version", cancellationToken);
            return data?.Version;
        }
        catch (OperationCanceledException) { throw; }
        catch { return null; }
    }

    public void Dispose() => _http.Dispose();

    public sealed record ChatMessage(
        [property: JsonPropertyName("role")] string Role,
        [property: JsonPropertyName("content")] string Content)
    {
        public static ChatMessage System(string content) => new("system", content);
        public static ChatMessage User(string content) => new("user", content);
        public static ChatMessage Assistant(string content) => new("assistant", content);
    }

    private record GenerateRequest(
        [property: JsonPropertyName("model")] string Model,
        [property: JsonPropertyName("prompt")] string Prompt,
        [property: JsonPropertyName("system"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? System,
        [property: JsonPropertyName("stream")] bool Stream);

    private record GenerateResponse([property: JsonPropertyName("response")] string Response);

    private record ChatRequest(
        [property: JsonPropertyName("model")] string Model,
        [property: JsonPropertyName("messages")] IReadOnlyList<ChatMessage> Messages,
        [property: JsonPropertyName("stream")] bool Stream);

    private record ChatResponse([property: JsonPropertyName("message")] ChatMessage? Message);

    private record VersionResponse([property: JsonPropertyName("version")] string Version);
}
