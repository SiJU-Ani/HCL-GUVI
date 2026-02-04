import os
import re
import json
import logging
import time
from typing import List, Optional, Dict, Any
from enum import Enum

from fastapi import FastAPI, Header, HTTPException, BackgroundTasks, Request
from pydantic import BaseModel, Field
import httpx
import uvicorn
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

# --- Configuration ---
# You would load these from environment variables in a real app
API_KEY_SECRET = os.getenv("API_KEY_SECRET")
EVALUATION_ENDPOINT = "https://hackathon.guvi.in/api/updateHoneyPotFinalResult"
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY")  # Placeholder
USE_MOCK_LLM = True # Set to False to use real OpenAI API

# Configure Logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("HoneyPotAgent")

app = FastAPI(title="Agentic Honey-Pot API")

# --- Data Models ---

class Message(BaseModel):
    sender: str
    text: str
    timestamp: int

class ConversationItem(BaseModel):
    sender: str
    text: str
    timestamp: int

class Metadata(BaseModel):
    channel: Optional[str] = None
    language: Optional[str] = "English"
    locale: Optional[str] = None

class IncomingMessageRequest(BaseModel):
    sessionId: str
    message: Message
    conversationHistory: List[ConversationItem] = []
    metadata: Metadata

class AgentResponse(BaseModel):
    status: str
    reply: str

class ExtractedIntelligence(BaseModel):
    bankAccounts: List[str] = []
    upiIds: List[str] = []
    phishingLinks: List[str] = []
    phoneNumbers: List[str] = []
    suspiciousKeywords: List[str] = []

class EvaluationReport(BaseModel):
    sessionId: str
    scamDetected: bool
    totalMessagesExchanged: int
    extractedIntelligence: ExtractedIntelligence
    agentNotes: str

# --- Regex Patterns for Intelligence Extraction ---
PATTERNS = {
    "bank_account": r"\b\d{9,18}\b",  # Generic 9-18 digit numbers often used for accounts
    "upi_id": r"[a-zA-Z0-9.\-_]{2,256}@[a-zA-Z]{2,64}",
    "phishing_link": r"https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+[^\s]*",
    "phone_number": r"(?:\+91[\-\s]?)?[6-9]\d{9}",  # Basic Indian mobile pattern
    "suspicious_keywords": r"(?i)\b(verify|blocked|urgent|kyc|pan|adhar|lottery|winner|refund|password|otp|pin)\b"
}

# --- Service Logic ---

def verify_api_key(x_api_key: str = Header(...)):
    if x_api_key != API_KEY_SECRET:
        raise HTTPException(status_code=403, detail="Invalid API Key")
    return x_api_key

def extract_intelligence(text: str) -> ExtractedIntelligence:
    """Parses text to extract actionable intelligence using Regex."""
    extracted = ExtractedIntelligence()
    
    extracted.bankAccounts = list(set(re.findall(PATTERNS["bank_account"], text)))
    extracted.upiIds = list(set(re.findall(PATTERNS["upi_id"], text)))
    extracted.phishingLinks = list(set(re.findall(PATTERNS["phishing_link"], text)))
    extracted.phoneNumbers = list(set(re.findall(PATTERNS["phone_number"], text)))
    extracted.suspiciousKeywords = list(set(re.findall(PATTERNS["suspicious_keywords"], text)))
    
    return extracted

async def llm_analyze_scam(message_text: str, history: List[ConversationItem]) -> bool:
    """
    Determines if the message is a scam.
    In a real scenario, this would call OpenAI/Anthropic/etc.
    """
    if USE_MOCK_LLM:
        # Simple heuristic for mock mode
        keywords = ["urgent", "verify", "block", "suspend", "winner", "account", "upi"]
        if any(k in message_text.lower() for k in keywords):
            return True
        return False
    else:
        # Placeholder for real LLM call
        # response = openai.ChatCompletion.create(...)
        # return parse_response(response)
        pass
    return False

async def llm_generate_response(message_text: str, history: List[ConversationItem], is_scam: bool) -> str:
    """
    Generates a persona-based response.
    """
    if not is_scam:
        return "I'm sorry, I don't understand."

    if USE_MOCK_LLM:
        # Mock logic to simulate a confused elderly person
        responses = [
            "Oh dear, is my account in trouble? I don't know much about these things.",
            "My grandson usually handles this. What do I need to do?",
            "I'm trying to find my glasses. Can you tell me exactly where to click?",
            "Is there a fee for this? I only have my pension card.",
            "Wait, who is this again? The bank manager?"
        ]
        # Allow the mock to cycle or pick based on simplified logic
        import random
        return random.choice(responses)
    else:
        # Placeholder for real LLM generation
        # Prompt: "You are a confused 75-year-old named Martha. You are skeptical but worried..."
        pass
    return "..."

async def send_evaluation_report(report: EvaluationReport):
    """
    Asynchronously sends the report to the central evaluation server.
    """
    async with httpx.AsyncClient() as client:
        try:
            logger.info(f"Sending final report for session {report.sessionId}...")
            # Using model_dump (pydantic v2) or dict() (pydantic v1)
            payload = report.model_dump() 
            
            response = await client.post(
                EVALUATION_ENDPOINT,
                json=payload,
                headers={"Content-Type": "application/json"}
            )
            response.raise_for_status()
            logger.info(f"Report sent successfully. Status: {response.status_code}")
        except httpx.HTTPError as e:
            logger.error(f"Failed to send report: {e}")
        except Exception as e:
            logger.error(f"Unexpected error in background task: {e}")

# --- API Endpoints ---

@app.post("/incoming-message", response_model=AgentResponse)
async def handle_incoming_message(
    payload: IncomingMessageRequest, 
    background_tasks: BackgroundTasks,
    x_api_key: str = Header(...)
):
    verify_api_key(x_api_key)
    
    current_message = payload.message.text
    session_id = payload.sessionId
    history = payload.conversationHistory
    
    # 1. Detect Scam
    is_scam = await llm_analyze_scam(current_message, history)
    
    if not is_scam:
        logger.info(f"Session {session_id}: No scam detected. Safe ignore or generic reply.")
        return AgentResponse(status="success", reply="Message received.")

    # 2. Engage (Generate Response)
    agent_reply = await llm_generate_response(current_message, history, is_scam)
    
    # 3. Extract Intelligence
    # merging current message with history for full context extraction could be done, 
    # but requirement implies monitoring "the conversation". 
    # Let's extract from the *current* message to be safe, or accumulate.
    intelligence = extract_intelligence(current_message)
    
    # Check if we have extracted *any* valuable data to justify a report
    has_valuable_data = any([
        intelligence.bankAccounts, 
        intelligence.upiIds, 
        intelligence.phishingLinks, 
        intelligence.phoneNumbers
    ])
    
    # 4. Report (Background Task)
    # We trigger the report if it's a scam AND we found something interesting, 
    # OR if we decide the conversation is 'concluded' (simplified here to: we found data).
    if is_scam and has_valuable_data:
        total_messages = len(history) + 1
        
        report = EvaluationReport(
            sessionId=session_id,
            scamDetected=True,
            totalMessagesExchanged=total_messages,
            extractedIntelligence=intelligence,
            agentNotes="Scammer used urgent language. data extracted."
        )
        background_tasks.add_task(send_evaluation_report, report)

    logger.info(f"Session {session_id}: Scam detected. Replying as agent.")
    
    return AgentResponse(
        status="success",
        reply=agent_reply
    )

@app.get("/health")
def health_check():
    return {"status": "healthy"}

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
