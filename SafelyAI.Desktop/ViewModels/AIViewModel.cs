using System.IO;
using System.Collections.ObjectModel;
using Microsoft.Win32;
using SafelyAI.Desktop.Helpers;
using SafelyAI.Desktop.Services;

namespace SafelyAI.Desktop.ViewModels;

public sealed record AIConversationItem(string Question, string Answer, bool UsedLocalModel, DateTime CreatedAt);

public sealed class AIViewModel : ObservableObject
{
    private readonly DesktopSession _session;
    private string _question = "";
    private string _answer = "Posez une question sur la sécurité de votre ordinateur.";
    private string _status = "Vérification d’Ollama…";
    private string _fileSummary = "Aucun fichier analysé par l’IA.";
    private bool _isBusy;

    public string Question { get => _question; set { if (Set(ref _question, value)) OnPropertyChanged(nameof(CanAsk)); } }
    public string Answer { get => _answer; private set => Set(ref _answer, value); }
    public string Status { get => _status; private set => Set(ref _status, value); }
    public string FileSummary { get => _fileSummary; private set => Set(ref _fileSummary, value); }
    public bool IsBusy { get => _isBusy; private set { if (Set(ref _isBusy, value)) OnPropertyChanged(nameof(CanAsk)); } }
    public bool CanAsk => !IsBusy && !string.IsNullOrWhiteSpace(Question);
    public ObservableCollection<AIConversationItem> History { get; } = [];
    public RelayCommand AskCommand { get; }
    public RelayCommand AnalyzeFileCommand { get; }
    public RelayCommand RefreshStatusCommand { get; }
    public RelayCommand ResetCommand { get; }

    public AIViewModel(DesktopSession session)
    {
        _session = session;
        AskCommand = new(_ => _ = AskAsync());
        AnalyzeFileCommand = new(_ => _ = AnalyzeFileAsync());
        RefreshStatusCommand = new(_ => _ = RefreshStatusAsync());
        ResetCommand = new(_ => ResetConversation());
        _ = RefreshStatusAsync();
    }

    private async Task RefreshStatusAsync()
    {
        try
        {
            bool available = await _session.IsOllamaAvailableAsync();
            if (!available)
            {
                Status = "Ollama indisponible · réponses hors ligne · modèle configuré : " + _session.AI.Options.Model;
                return;
            }

            bool installed = await _session.IsAIModelInstalledAsync();
            Status = installed
                ? "Ollama connecté · modèle local " + _session.AI.Options.Model + " prêt"
                : "Ollama connecté, mais " + _session.AI.Options.Model + " n’est pas installé · réponses hors ligne";
        }
        catch (Exception ex) { Status = "Vérification impossible : " + ex.Message; }
    }

    private async Task AskAsync()
    {
        if (!CanAsk) return;
        IsBusy = true;
        try
        {
            string question = Question.Trim();
            var reply = await _session.AskSecurityAssistantAsync(question);
            Answer = reply.Answer;
            History.Insert(0, new AIConversationItem(question, reply.Answer, reply.UsedLocalModel, reply.CreatedAt.ToLocalTime()));
            Question = "";
        }
        catch (Exception ex) { Answer = "La question n’a pas pu être traitée : " + ex.Message; }
        finally { IsBusy = false; }
    }

    private async Task AnalyzeFileAsync()
    {
        var dialog = new OpenFileDialog { Title = "Choisir un fichier à analyser avec l’IA", CheckFileExists = true, Multiselect = false };
        if (dialog.ShowDialog() != true) return;
        IsBusy = true;
        try
        {
            var result = await _session.AnalyzeFileWithAIAsync(dialog.FileName);
            FileSummary = Path.GetFileName(result.Path) + " · " + result.ThreatLevel + " · score " + result.Score + "/100\n" +
                          result.Explanation + "\n" +
                          (result.Recommendations.Count == 0 ? "Aucune recommandation supplémentaire." : string.Join("\n• ", result.Recommendations.Prepend("Recommandations :")));
        }
        catch (Exception ex) { FileSummary = "Analyse impossible : " + ex.Message; }
        finally { IsBusy = false; }
    }

    private void ResetConversation()
    {
        _session.AI.Assistant.Reset();
        History.Clear();
        Answer = "Conversation réinitialisée.";
    }
}
