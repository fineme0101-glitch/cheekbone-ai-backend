
const LIMITS = {
  completion: 25,
  theme: 20,
  blending: 20,
  symmetry: 15,
  harmony: 10,
  polish: 10
};

const SCHEMA = {
  type: "object",
  additionalProperties: false,
  properties: {
    completion: { type: "integer" },
    theme: { type: "integer" },
    blending: { type: "integer" },
    symmetry: { type: "integer" },
    harmony: { type: "integer" },
    polish: { type: "integer" },
    feedback: {
      type: "array",
      items: { type: "string" }
    }
  },
  required: [
    "completion",
    "theme",
    "blending",
    "symmetry",
    "harmony",
    "polish",
    "feedback"
  ]
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization"
    }
  });
}

export default {
  async fetch(request, env) {

    // CORS preflight
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "POST, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type, Authorization"
        }
      });
    }

    // Only POST is allowed
    if (request.method !== "POST") {
      return json({ error: "Method not allowed" }, 405);
    }

    // Check OpenAI Secret
    if (!env.OPENAI_API_KEY) {
      return json({
        error: "OPENAI_API_KEY is missing"
      }, 500);
    }

    let body;

    try {
      body = await request.json();
    } catch {
      return json({ error: "Invalid JSON" }, 400);
    }

    const imageData = body?.imageData;
    const prompt = body?.prompt;

    // Validate image
    if (
      typeof imageData !== "string" ||
      !/^data:image\/(png|jpeg|jpg|webp);base64,/i.test(imageData)
    ) {
      return json({ error: "Invalid image data" }, 400);
    }

    if (imageData.length > 8000000) {
      return json({ error: "Image too large" }, 413);
    }

    // Validate prompt
    if (
      typeof prompt !== "string" ||
      prompt.length < 20 ||
      prompt.length > 6000
    ) {
      return json({ error: "Invalid judging prompt" }, 400);
    }

    try {

      const response = await fetch(
        "https://api.openai.com/v1/responses",
        {
          method: "POST",
          headers: {
            "Authorization": `Bearer ${env.OPENAI_API_KEY}`,
            "Content-Type": "application/json"
          },
          body: JSON.stringify({
            model: env.OPENAI_MODEL || "gpt-4.1-mini",
            store: false,
            input: [
              {
                role: "user",
                content: [
                  {
                    type: "input_text",
                    text:
                      prompt +
                      "\nEvaluate visible makeup artistry only. " +
                      "Do not judge the person's identity, appearance, " +
                      "or facial attractiveness. " +
                      "Return scores according to the six categories. " +
                      "Be fair, consistent and specific."
                  },
                  {
                    type: "input_image",
                    image_url: imageData,
                    detail: "high"
                  }
                ]
              }
            ],
            text: {
              format: {
                type: "json_schema",
                name: "cheekbone_judgement",
                strict: true,
                schema: SCHEMA
              }
            }
          })
        }
      );

      const data = await response.json();

      if (!response.ok) {
        return json({
          error:
            data.error?.message ||
            "OpenAI request failed"
        }, 502);
      }

      // Extract OpenAI response
      let resultText = "";

      for (const item of data.output || []) {
        if (item.type === "message") {
          for (const part of item.content || []) {
            if (part.type === "output_text") {
              resultText += part.text;
            }
          }
        }
      }

      if (!resultText) {
        return json({
          error: "No AI result returned"
        }, 502);
      }

      // Parse AI scores
      let scores;

      try {
        scores = JSON.parse(resultText);
      } catch {
        return json({
          error: "Invalid AI response JSON"
        }, 502);
      }

      // Validate six score categories
      for (const [key, max] of Object.entries(LIMITS)) {
        if (
          !Number.isInteger(scores[key]) ||
          scores[key] < 0 ||
          scores[key] > max
        ) {
          return json({
            error: "Invalid score: " + key
          }, 502);
        }
      }

      // Validate feedback
      if (
        !Array.isArray(scores.feedback) ||
        scores.feedback.length < 1 ||
        scores.feedback.some(
          item => typeof item !== "string"
        )
      ) {
        return json({
          error: "Invalid feedback"
        }, 502);
      }

      // Calculate total score
      const total = Object.keys(LIMITS).reduce(
        (sum, key) => sum + scores[key],
        0
      );

      return json({
        resultText: JSON.stringify({
          ...scores,
          total
        })
      });

    } catch (error) {

      return json({
        error: error.message || "Evaluation failed"
      }, 502);

    }
  }
};
