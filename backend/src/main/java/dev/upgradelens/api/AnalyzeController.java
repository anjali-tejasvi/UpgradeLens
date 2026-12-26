package dev.upgradelens.api;

import dev.upgradelens.model.AnalysisReport;
import dev.upgradelens.model.AnalyzeRequest;
import dev.upgradelens.service.AnalysisService;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * REST controller for {@code POST /api/v1/analyze}.
 */
@RestController
@RequestMapping("/api/v1")
public class AnalyzeController {

    private final AnalysisService analysisService;

    public AnalyzeController(AnalysisService analysisService) {
        this.analysisService = analysisService;
    }

    @PostMapping("/analyze")
    public AnalysisReport analyze(@RequestBody AnalyzeRequest request) {
        String pomXml = request != null ? request.pomXml() : null;
        return analysisService.analyze(pomXml);
    }
}
